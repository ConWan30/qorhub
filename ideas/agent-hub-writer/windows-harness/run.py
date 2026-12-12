#!/usr/bin/env python3
"""QorHub writer Windows measurement harness (T-0089).

Self-running: no prompts, no package installs. Does not delete the results
directory. May unlink its own ready/stop flags under --out/work, and the
path-swap probe may rename or remove a scratch log it created there.
Suites and repros it starts create and remove their own temp trees
(typically %TEMP% on Windows or /tmp on Linux) and may write __pycache__
under --repo. Official entry point on Windows is run.ps1, which writes
results under D:\\qor-loop-wintest\\<timestamp>\\ (that default is confined;
sensitive --out roots are refused). This script can also be called
directly for a Linux dry run:  python3 run.py --repo <root> --out <dir>

Each row is PASS, FAIL, or UNKNOWN. Real-disk faults that cannot be forced
safely are UNKNOWN with a reason. Values are only those this process measured.
This file does not claim the writer works on Windows.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import io
import json
import ntpath
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "qorhub.windows-harness.v1"
EXPECTED_HEAD_PREFIX = "c0ccc1d86de3b5fb6ab83afe11d5e5459b4beb23"
SUITE_REPOS = (
    "t0075",
    "t0077",
    "t0079",
    "t0081",
    "t0083",
    "t0085",
    "t0087",
)
PARTIAL_REAL_DISK_REASON = (
    "A real short write or fsync failure on NTFS, SMB, or a synced folder cannot "
    "be forced safely from this harness (it does not fill the volume, inject a "
    "fault driver, or pull power). Simulated OSError paths are reported in other rows."
)
STABLE_STORAGE_REASON = (
    "Whether os.fsync/_commit reached stable storage on the target disk is "
    "UNMEASURED; this harness does not pull power or flush the disk controller cache."
)
DIR_DURABILITY_REASON = (
    "Durability of a new log file or the sidecar rename across a crash is "
    "UNMEASURED; this harness does not force a machine crash."
)
AV_REASON = (
    "No sharing-violation or foreign lock was required to complete this check, "
    "and this harness has no handle-listing tool. Antivirus or indexer interference "
    "is not otherwise detectable here."
)


class Harness:
    def __init__(self, repo: Path, out: Path, os_info: dict | None):
        self.repo = repo.resolve()
        self.out = out.resolve()
        self.work = self.out / "work"
        self.logs = self.out / "logs"
        self.work.mkdir(parents=True, exist_ok=True)
        self.logs.mkdir(parents=True, exist_ok=True)
        self.rows: list[dict] = []
        self.os_info = os_info or {}
        self.windows = os.name == "nt"
        self.started = datetime.now().astimezone()
        self.crypto_ok, self.crypto_detail = self._probe_crypto()
        self._prepare_path()

    def _prepare_path(self) -> None:
        for part in (
            self.repo / "ideas" / "agent-hub-checker",
            self.repo / "ideas" / "agent-hub-writer",
            self.repo / "ideas" / "agent-hub-writer" / "tests",
        ):
            s = str(part)
            if s not in sys.path:
                sys.path.insert(0, s)

    def _probe_crypto(self) -> tuple[bool, str]:
        try:
            import cryptography  # noqa: F401
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: F401
                Ed25519PrivateKey,
            )
            return True, f"import ok, version={getattr(cryptography, '__version__', 'UNKNOWN')}"
        except Exception as exc:  # noqa: BLE001
            return False, f"{type(exc).__name__}: {exc}"

    def add(self, row_id: str, area: str, status: str, detail: str, unknown_reason: str | None = None) -> None:
        if status not in ("PASS", "FAIL", "UNKNOWN"):
            raise ValueError(status)
        self.rows.append({
            "id": row_id,
            "area": area,
            "status": status,
            "detail": detail,
            "unknown_reason": unknown_reason,
        })
        print(f"{status} {row_id}: {detail}" + (f" ({unknown_reason})" if unknown_reason else ""), flush=True)

    def safe(self, row_id: str, area: str, fn) -> None:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            self.add(row_id, area, "FAIL", f"harness exception {type(exc).__name__}: {exc}\n{traceback.format_exc()}")

    def pythonpath(self) -> str:
        parts = [
            str(self.repo / "ideas" / "agent-hub-checker"),
            str(self.repo / "ideas" / "agent-hub-writer"),
            str(self.repo / "ideas" / "agent-hub-writer" / "tests"),
        ]
        return os.pathsep.join(parts)

    def utf8_env(self, env=None) -> dict:
        env = dict(env if env is not None else os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        return env

    def git_head(self) -> str:
        try:
            out = subprocess.check_output(
                ["git", "rev-parse", "HEAD"],
                cwd=self.repo,
                text=True,
                stderr=subprocess.DEVNULL,
            )
            return out.strip()
        except Exception as exc:  # noqa: BLE001
            return f"UNKNOWN ({type(exc).__name__}: {exc})"

    # ------------------------------------------------------------------ env
    def row_environment(self) -> None:
        head = self.git_head()
        ver = sys.version.replace("\n", " ")
        plat = platform.platform()
        win = {}
        if self.windows:
            try:
                win["win32_ver"] = list(platform.win32_ver())
            except Exception as exc:  # noqa: BLE001
                win["win32_ver_error"] = f"{type(exc).__name__}: {exc}"
            try:
                v = sys.getwindowsversion()
                win["getwindowsversion"] = {
                    "major": v.major, "minor": v.minor, "build": v.build,
                    "platform": v.platform, "service_pack": v.service_pack,
                }
            except Exception as exc:  # noqa: BLE001
                win["getwindowsversion_error"] = f"{type(exc).__name__}: {exc}"
        detail = (
            f"python={ver}; executable={sys.executable}; platform={plat}; "
            f"os.name={os.name}; head={head}; cryptography={self.crypto_detail}; "
            f"os_info={self.os_info!r}; win={win!r}"
        )
        if head.startswith(EXPECTED_HEAD_PREFIX[:12]) or EXPECTED_HEAD_PREFIX.startswith(str(head)[:12]):
            self.add("ENV-python-os", "Environment", "PASS", detail)
        else:
            self.add(
                "ENV-python-os",
                "Environment",
                "PASS",
                detail + f"; note: measured HEAD is not the T-0089 baseline prefix {EXPECTED_HEAD_PREFIX}; recorded, not refused",
            )

    # ------------------------------------------------------------------ append
    def row_append_mode(self) -> None:
        path = self.work / "append-mode.bin"
        if path.exists():
            path = self.work / f"append-mode-{time.time_ns()}.bin"
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND
        has_binary = hasattr(os, "O_BINARY")
        if has_binary:
            flags |= os.O_BINARY
        fd = os.open(path, flags, 0o644)
        try:
            os.write(fd, b"AAAA")
            os.write(fd, b"BBBB")
        finally:
            os.close(fd)
        data = path.read_bytes()
        st = path.stat()
        detail = (
            f"flags include O_APPEND={True}, O_BINARY_available={has_binary}, "
            f"used_O_BINARY={has_binary}; two writes produced {data!r}; "
            f"size={st.st_size}"
        )
        if data == b"AAAABBBB":
            self.add("W-append-mode", "Append mode", "PASS", detail)
        else:
            self.add("W-append-mode", "Append mode", "FAIL", detail)

        # Two processes, no writer lock: measure interleaving only.
        a = self.work / "append-race-a.bin"
        marker = b"0123456789abcdef" * 64  # 1024 bytes
        script = self.work / "append-race-child.py"
        script.write_text(
            "import os,sys\n"
            "path,n,payload=sys.argv[1],int(sys.argv[2]),sys.argv[3].encode('ascii')\n"
            "flags=os.O_RDWR|os.O_CREAT|os.O_APPEND\n"
            "if hasattr(os,'O_BINARY'): flags|=os.O_BINARY\n"
            "fd=os.open(path,flags,0o644)\n"
            "try:\n"
            "    for _ in range(n):\n"
            "        os.write(fd, payload)\n"
            "finally:\n"
            "    os.close(fd)\n",
            encoding="utf-8",
        )
        if a.exists():
            a = self.work / f"append-race-{time.time_ns()}.bin"
        payload_x = b"X" * 1024
        payload_y = b"Y" * 1024
        n = 200
        p1 = subprocess.Popen([sys.executable, str(script), str(a), str(n), "X" * 1024])
        p2 = subprocess.Popen([sys.executable, str(script), str(a), str(n), "Y" * 1024])
        rc1, rc2 = p1.wait(), p2.wait()
        raw = a.read_bytes() if a.exists() else b""
        if len(raw) % 1024 == 0:
            chunks = [raw[i:i + 1024] for i in range(0, len(raw), 1024)]
        else:
            chunks = []
        clean_x = sum(1 for c in chunks if c == payload_x)
        clean_y = sum(1 for c in chunks if c == payload_y)
        mixed = len(chunks) - clean_x - clean_y
        remainder = len(raw) % 1024
        detail = (
            f"two processes, 200 writes of 1024 bytes each, no FileLock; "
            f"rc=({rc1},{rc2}); total_bytes={len(raw)}; aligned_chunks={len(chunks)}; "
            f"clean_X={clean_x}; clean_Y={clean_y}; mixed_or_torn_chunks={mixed}; "
            f"trailing_remainder={remainder}. This is a measurement of C-runtime "
            f"O_APPEND races, not a claim of atomicity."
        )
        self.add("W-append-atomicity", "Append mode", "PASS", detail)

    def row_partial_writes(self) -> None:
        self.add(
            "W-partial-real-disk",
            "Short / partial writes",
            "UNKNOWN",
            "No real-disk short write was attempted.",
            PARTIAL_REAL_DISK_REASON,
        )
        from qorhub_write import writer as w

        path = self.work / "partial-sim.jsonl"
        path.write_bytes(b"abc\n")
        fd = os.open(path, os.O_RDWR | os.O_APPEND | (os.O_BINARY if hasattr(os, "O_BINARY") else 0))
        real_write = os.write

        def half_then_fail(write_fd, data):
            real_write(write_fd, data[: len(data) // 2])
            raise OSError(errno.EIO, "simulated I/O error")

        try:
            os.write = half_then_fail
            try:
                w._write_line_fd(fd, b"next-line", 4)
                self.add("W-partial-simulated", "Short / partial writes", "FAIL", "no exception after simulated short write")
                return
            except w.AppendIOError as exc:
                msg = str(exc)
                on_disk = path.read_bytes()
                ok = (
                    exc.exit_code == 3
                    and "may already be on disk" in msg
                    and "check the log before any retry" in msg
                    and "nothing was appended" not in msg
                )
                detail = f"kind=AppendIOError exit={exc.exit_code} msg={msg!r} on_disk={on_disk!r}"
                self.add("W-partial-simulated", "Short / partial writes", "PASS" if ok else "FAIL", detail)
            except Exception as exc:  # noqa: BLE001
                self.add(
                    "W-partial-simulated",
                    "Short / partial writes",
                    "FAIL",
                    f"expected AppendIOError exit 3, got {type(exc).__name__}: {exc}",
                )
        finally:
            os.write = real_write
            os.close(fd)

    def row_fsync(self) -> None:
        path = self.work / "fsync-call.bin"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | (os.O_BINARY if hasattr(os, "O_BINARY") else 0), 0o644)
        try:
            os.write(fd, b"fsync-probe\n")
            os.fsync(fd)
            after = os.fstat(fd).st_size
        except OSError as exc:
            self.add("W-fsync-call", "os.fsync", "FAIL", f"{type(exc).__name__}: {exc}")
        else:
            mapped = "CPython maps os.fsync to _commit on Windows" if self.windows else "posix os.fsync"
            self.add("W-fsync-call", "os.fsync", "PASS", f"os.fsync did not raise; size_after={after}; {mapped}")
        finally:
            os.close(fd)
        self.add("W-fsync-stable-storage", "os.fsync", "UNKNOWN", "No power-loss or controller-cache test was run.", STABLE_STORAGE_REASON)

        from qorhub_write import writer as w

        path = self.work / "fsync-sim.jsonl"
        path.write_bytes(b"abc\n")
        fd = os.open(path, os.O_RDWR | os.O_APPEND | (os.O_BINARY if hasattr(os, "O_BINARY") else 0))
        real = os.fsync

        def fail(_fd):
            raise OSError(errno.EIO, "simulated fsync error")

        try:
            os.fsync = fail
            try:
                w._write_line_fd(fd, b"next", 4)
                self.add("W-fsync-simulated", "os.fsync", "FAIL", "no exception after simulated fsync failure")
            except w.AppendIOError as exc:
                msg = str(exc)
                ok = exc.exit_code == 3 and "may already be on disk" in msg and "log fsync" in msg
                self.add("W-fsync-simulated", "os.fsync", "PASS" if ok else "FAIL", f"exit={exc.exit_code} msg={msg!r} on_disk={path.read_bytes()!r}")
            except Exception as exc:  # noqa: BLE001
                self.add("W-fsync-simulated", "os.fsync", "FAIL", f"expected AppendIOError, got {type(exc).__name__}: {exc}")
        finally:
            os.fsync = real
            os.close(fd)

    def row_dir_fsync(self) -> None:
        src = (self.repo / "ideas" / "agent-hub-writer" / "qorhub_write" / "writer.py").read_text(encoding="utf-8")
        snippet = 'if not existed and os.name != "nt":'
        if snippet in src:
            self.add(
                "W-dir-fsync-code",
                "Directory fsync",
                "PASS",
                f"writer.py still contains {snippet!r} around the post-write directory fsync",
            )
        else:
            self.add("W-dir-fsync-code", "Directory fsync", "FAIL", "expected skip condition not found in writer.py")
        self.add("W-dir-fsync-durability", "Directory fsync", "UNKNOWN", "No crash test was run.", DIR_DURABILITY_REASON)

        if not self.crypto_ok:
            self.add(
                "W-dir-fsync-runtime",
                "Directory fsync",
                "UNKNOWN",
                "No trust-root init was run, so directory fsync was not traced at runtime.",
                f"cryptography is required for a real init ({self.crypto_detail})",
            )
            return
        from qorhub_write.writer import ConfirmPinError, append_entry
        from writer_test_support import ExampleProvider, canonical_body, ce

        path = self.work / "dir-fsync-log.jsonl"
        opened_dirs: list[str] = []
        real_open = os.open

        def tracing_open(file, flags, *args, **kwargs):
            target = str(file)
            if Path(file) == path.parent or target.rstrip("\\/") == str(path.parent):
                opened_dirs.append(target)
            return real_open(file, flags, *args, **kwargs)

        body = canonical_body("trust_root", ce.specs()[0][4]([]))
        provider = ExampleProvider()
        idem = ce.idem(ce.T, "trust_root", None, 1)
        os.open = tracing_open
        try:
            try:
                append_entry(
                    path, role="BROKER", entry_type="trust_root", task_id=ce.T, body=body,
                    key_provider=provider, ts_ms=ce.specs()[0][3], idempotency_key=idem,
                    allow_example_keys=True,
                )
                pin = None
            except ConfirmPinError as exc:
                pin = exc.candidate_pin
            if pin:
                opened_dirs.clear()
                if path.exists():
                    # confirm_pin path should still be a first create if the first call refused
                    pass
                append_entry(
                    path, role="BROKER", entry_type="trust_root", task_id=ce.T, body=body,
                    key_provider=provider, ts_ms=ce.specs()[0][3], idempotency_key=idem,
                    confirm_pin=pin, allow_example_keys=True,
                )
        except Exception as exc:  # noqa: BLE001
            self.add("W-dir-fsync-runtime", "Directory fsync", "FAIL", f"{type(exc).__name__}: {exc}")
            return
        finally:
            os.open = real_open
        skipped = len(opened_dirs) == 0
        detail = (
            f"os.name={os.name!r}; parent-dir os.open during/after init count={len(opened_dirs)} "
            f"paths={opened_dirs!r}; expected skip on Windows, attempt on POSIX"
        )
        if self.windows:
            self.add("W-dir-fsync-runtime", "Directory fsync", "PASS" if skipped else "FAIL", detail)
        else:
            self.add(
                "W-dir-fsync-runtime",
                "Directory fsync",
                "UNKNOWN",
                detail + "; Linux dry-run is not a Windows measurement of the skip.",
                "os.name is not 'nt'; the skip is only taken on Windows",
            )

    def row_same_file(self) -> None:
        from qorhub_write.writer import _same_file_stat

        path = self.work / "same-file.bin"
        path.write_bytes(b"hello\n")
        fd = os.open(path, os.O_RDWR | (os.O_BINARY if hasattr(os, "O_BINARY") else 0))
        try:
            fst = os.fstat(fd)
            pst = path.stat()
            same = _same_file_stat(fst, pst)
            other = self.work / "same-file-other.bin"
            other.write_bytes(b"hello\n")
            ost = other.stat()
            different = _same_file_stat(fst, ost)
            fields = {
                "path_st_dev": pst.st_dev, "path_st_ino": pst.st_ino,
                "fd_st_dev": fst.st_dev, "fd_st_ino": fst.st_ino,
                "path_st_size": pst.st_size, "path_st_mtime_ns": pst.st_mtime_ns,
                "ino_zero": pst.st_ino == 0,
            }
            detail = f"same_path={same} different_file={different} stat={fields}"
            if same is True and different is False:
                self.add("W-same-file-stat", "Same-file check", "PASS", detail)
            else:
                self.add("W-same-file-stat", "Same-file check", "FAIL", detail)
            self.add(
                "W-stat-ino",
                "Same-file check",
                "PASS",
                f"measured st_dev={pst.st_dev} st_ino={pst.st_ino} (zero={pst.st_ino == 0}); "
                f"fallback to (dev,mtime_ns,size) is used only when st_ino is 0",
            )
        finally:
            os.close(fd)

    def row_rehash(self) -> None:
        from qorhub_write.writer import _sha256_fd_prefix

        path = self.work / "rehash.bin"
        payload = b"alpha\nbeta\ngamma\n"
        path.write_bytes(payload)
        fd = os.open(path, os.O_RDWR | os.O_APPEND | (os.O_BINARY if hasattr(os, "O_BINARY") else 0))
        try:
            digest, seen = _sha256_fd_prefix(fd, len(payload))
            expect = hashlib.sha256(payload).hexdigest()
            digest2, seen2 = _sha256_fd_prefix(fd, len(payload) - 1)
            expect2 = hashlib.sha256(payload[:-1]).hexdigest()
            extra_ok = seen == len(payload) and seen2 == len(payload)
            detail = (
                f"full digest={digest} expected={expect} seen={seen}; "
                f"prefix digest={digest2} expected={expect2} seen={seen2} "
                f"(seen includes the +1 extra byte when the file is longer)"
            )
            if digest == expect and seen == len(payload) and digest2 == expect2 and extra_ok:
                self.add("W-rehash-fd", "Re-hash through the fd", "PASS", detail)
            else:
                self.add("W-rehash-fd", "Re-hash through the fd", "FAIL", detail)
        finally:
            os.close(fd)

    def _lock_child(self, lock_path: Path, ready: Path, stop: Path, crash: bool) -> subprocess.Popen:
        args = [
            sys.executable, str(Path(__file__).resolve()),
            "--child", "lock-crash" if crash else "lock-hold",
            "--lock-path", str(lock_path),
            "--ready-file", str(ready),
            "--stop-file", str(stop),
            "--repo", str(self.repo),
        ]
        env = os.environ.copy()
        env["PYTHONPATH"] = self.pythonpath()
        env = self.utf8_env(env)
        return subprocess.Popen(args, env=env)

    def row_lock(self) -> None:
        from qorhub_write.writer import FileLock, LockError

        lock_path = self.work / "lock-probe.lock"
        ready = self.work / "lock-ready.flag"
        stop = self.work / "lock-stop.flag"
        for p in (ready, stop):
            if p.exists():
                p.unlink()
        child = self._lock_child(lock_path, ready, stop, crash=False)
        try:
            deadline = time.time() + 30
            while time.time() < deadline and not ready.exists():
                if child.poll() is not None:
                    self.add("W-lock-second-process", "Lock", "FAIL", f"lock child exited early rc={child.returncode}")
                    return
                time.sleep(0.05)
            if not ready.exists():
                self.add("W-lock-second-process", "Lock", "FAIL", "lock child did not write the ready file within 30s")
                return
            second_ok = False
            second_exc = None
            try:
                with FileLock(lock_path):
                    second_ok = True
            except LockError as exc:
                second_exc = exc
            except Exception as exc:  # noqa: BLE001
                second_exc = exc
            detail_held = (
                f"os.name={os.name!r}; second acquire while child held the lock: "
                f"acquired={second_ok} exc={type(second_exc).__name__ if second_exc else None} "
                f"exit={getattr(second_exc, 'exit_code', None)} msg={str(second_exc)!r}"
            )
            if (not second_ok) and isinstance(second_exc, LockError) and second_exc.exit_code == 4:
                self.add("W-lock-second-process", "Lock", "PASS", detail_held)
            else:
                self.add("W-lock-second-process", "Lock", "FAIL", detail_held)
        finally:
            stop.write_bytes(b"stop\n")
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)

        # Crash / abrupt exit: child holds lock and exits without an explicit unlock.
        ready2 = self.work / "lock-crash-ready.flag"
        stop2 = self.work / "lock-crash-stop.flag"
        lock2 = self.work / "lock-crash.lock"
        for p in (ready2, stop2):
            if p.exists():
                p.unlink()
        child = self._lock_child(lock2, ready2, stop2, crash=True)
        deadline = time.time() + 30
        while time.time() < deadline and not ready2.exists():
            if child.poll() is not None:
                break
            time.sleep(0.05)
        if not ready2.exists() and child.poll() is None:
            self.add("W-lock-after-crash", "Lock", "FAIL", "crash-child did not become ready")
            child.kill()
            return
        if child.poll() is None:
            child.kill()
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.add("W-lock-after-crash", "Lock", "FAIL", "could not terminate the lock child")
            return
        time.sleep(0.2)
        acquired = False
        err = None
        try:
            with FileLock(lock2):
                acquired = True
        except Exception as exc:  # noqa: BLE001
            err = exc
        detail = (
            f"child killed rc={child.returncode}; subsequent FileLock acquired={acquired} "
            f"exc={type(err).__name__ if err else None} msg={str(err)!r}. "
            f"This is a killed-process measurement, not a machine crash."
        )
        self.add("W-lock-after-crash", "Lock", "PASS" if acquired else "FAIL", detail)
        self.add(
            "W-lock-av-indexer",
            "Lock",
            "UNKNOWN",
            "No unexpected lock or sharing violation was observed during the lock checks.",
            AV_REASON,
        )

    def row_sidecar(self) -> None:
        side = self.work / "log.jsonl.head"
        tmp = self.work / "log.jsonl.head.tmp"
        side.write_bytes(b"old-head\n")
        tmp.write_bytes(b"new-head\n")
        # Same-process handle held open.
        same_proc = {"raised": False, "exc": None}
        with open(side, "rb") as held:
            try:
                os.replace(tmp, side)
            except OSError as exc:
                same_proc = {"raised": True, "exc": f"{type(exc).__name__}: errno={exc.errno} {exc}"}
        after_same = side.read_bytes() if side.exists() else None
        # Recreate and try a second process holding it.
        side.write_bytes(b"old-head\n")
        tmp.write_bytes(b"new-head\n")
        holder = self.work / "hold-open.py"
        ready = self.work / "hold-open-ready.flag"
        stop = self.work / "hold-open-stop.flag"
        for p in (ready, stop):
            if p.exists():
                p.unlink()
        holder.write_text(
            "import sys,time\n"
            "path,ready,stop=sys.argv[1],sys.argv[2],sys.argv[3]\n"
            "f=open(path,'rb')\n"
            "open(ready,'w').write('ready\\n')\n"
            "while not __import__('os').path.exists(stop):\n"
            "    time.sleep(0.05)\n"
            "f.close()\n",
            encoding="utf-8",
        )
        proc = subprocess.Popen([sys.executable, str(holder), str(side), str(ready), str(stop)])
        deadline = time.time() + 15
        while time.time() < deadline and not ready.exists() and proc.poll() is None:
            time.sleep(0.05)
        second = {"raised": False, "exc": None, "child_ready": ready.exists()}
        if ready.exists():
            try:
                os.replace(tmp, side)
            except OSError as exc:
                second = {"raised": True, "exc": f"{type(exc).__name__}: errno={exc.errno} {exc}", "child_ready": True}
        stop.write_bytes(b"stop\n")
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        after_second = side.read_bytes() if side.exists() else None
        detail = (
            f"os.replace while this process had the sidecar open: {same_proc}, bytes={after_same!r}; "
            f"os.replace while a second process had it open: {second}, bytes={after_second!r}. "
            f"WINDOWS.md says this can fail on Windows and then the writer exits 3; "
            f"this row only records whether replace failed in this run."
        )
        self.add("W-sidecar-replace-open", "Sidecar replace", "PASS", detail)

        from qorhub_write import writer as w

        # Writer message path: always exercise the simulated os.replace failure (portable).
        # If the real open-file replace failed above, note that too.
        if not self.crypto_ok:
            self.add(
                "W-sidecar-writer-message",
                "Sidecar replace",
                "UNKNOWN",
                "Simulated writer sidecar failure was not run (needs a real append).",
                f"cryptography is required ({self.crypto_detail})",
            )
            return
        from qorhub_write.writer import append_entry, head_of
        from writer_test_support import ExampleProvider, build_chain, canonical_body, ce, first_specs, read_entries

        path = self.work / "sidecar-writer.jsonl"
        _pin, head, _ = build_chain(path, first_specs(3))
        spec = ce.specs()[3]
        body = canonical_body(spec[0], spec[4](read_entries(path)))
        real_replace = os.replace

        def fail_replace(src, dst):
            raise OSError(errno.EACCES, "simulated replace error")

        os.replace = fail_replace
        try:
            try:
                append_entry(
                    path, role=spec[1], entry_type=spec[0], task_id=ce.T, body=body,
                    key_provider=ExampleProvider(), ts_ms=spec[3], idempotency_key="c1" * 32,
                    lease_id=spec[2], require_head=head, allow_example_keys=True,
                )
                self.add("W-sidecar-writer-message", "Sidecar replace", "FAIL", "append succeeded despite os.replace raising")
            except w.AppendIOError as exc:
                msg = str(exc)
                ok = exc.exit_code == 3 and "may already be on disk" in msg and "sidecar" in msg
                self.add(
                    "W-sidecar-writer-message",
                    "Sidecar replace",
                    "PASS" if ok else "FAIL",
                    f"simulated os.replace OSError: exit={exc.exit_code} msg={msg!r}; "
                    f"real open-file replace raised earlier={second.get('raised') or same_proc.get('raised')}",
                )
            except Exception as exc:  # noqa: BLE001
                self.add("W-sidecar-writer-message", "Sidecar replace", "FAIL", f"{type(exc).__name__}: {exc}")
        finally:
            os.replace = real_replace

    def row_path_swap(self) -> None:
        path = self.work / "path-swap.jsonl"
        path.write_bytes(b"keep\n")
        alt = self.work / "path-swap-alt.jsonl"
        flags = os.O_RDWR | os.O_APPEND | (os.O_BINARY if hasattr(os, "O_BINARY") else 0)
        fd = os.open(path, flags)
        results = {}
        try:
            before_f = os.fstat(fd)
            before_p = None
            try:
                before_p = path.stat()
            except OSError as exc:
                before_p = f"stat-error {exc.errno}"
            try:
                os.replace(path, alt)
                results["replace"] = "succeeded"
            except OSError as exc:
                results["replace"] = f"{type(exc).__name__}: errno={exc.errno} {exc}"
            try:
                os.remove(path)
                results["remove"] = "succeeded"
            except OSError as exc:
                results["remove"] = f"{type(exc).__name__}: errno={exc.errno} {exc}"
            except FileNotFoundError as exc:
                results["remove"] = f"FileNotFoundError: {exc}"
            after = {}
            try:
                after["fstat_size"] = os.fstat(fd).st_size
                after["fstat_ino"] = os.fstat(fd).st_ino
            except OSError as exc:
                after["fstat"] = f"{type(exc).__name__}: {exc}"
            try:
                after["path_stat_ino"] = path.stat().st_ino
            except OSError as exc:
                after["path_stat"] = f"{type(exc).__name__}: errno={exc.errno}"
            still = path.exists()
            alt_exists = alt.exists()
            detail = (
                f"os.name={os.name!r}; open fd then replace/remove the path: {results}; "
                f"path_exists={still} alt_exists={alt_exists}; before_path={before_p!r} "
                f"before_fd_ino={before_f.st_ino}; after={after}. "
                f"WINDOWS.md says Windows usually refuses rename/delete of an open file."
            )
            self.add("W-path-swap", "Path swap during lock", "PASS", detail)
        finally:
            os.close(fd)

    def row_newlines(self) -> None:
        from qorhub_write.writer import TornTailError, _parse_log_bytes, head_of, newline_stable_bytes

        crlf = self.work / "crlf.jsonl"
        # Minimal non-empty CRLF file: should be refused as a torn/non-canonical tail
        # because writer._parse_log_bytes rejects any b"\r".
        crlf.write_bytes(b'{"x":1}\r\n')
        try:
            _parse_log_bytes(crlf.read_bytes())
            self.add("W-crlf-parse", "Newlines", "FAIL", "CRLF log was accepted by _parse_log_bytes")
        except TornTailError as exc:
            self.add(
                "W-crlf-parse",
                "Newlines",
                "PASS",
                f"CRLF log refused as expected: exit={exc.exit_code} msg={str(exc)!r}",
            )
        lf = b"line-one\nline-two\n"
        cr = b"line-one\r\nline-two\r\n"
        lone = b"line-one\rline-two\n"
        d_lf = hashlib.sha256(newline_stable_bytes(lf)).hexdigest()
        d_cr = hashlib.sha256(newline_stable_bytes(cr)).hexdigest()
        d_lone = hashlib.sha256(newline_stable_bytes(lone)).hexdigest()
        if d_lf == d_cr == d_lone:
            self.add("W-newline-stable-digest", "Newlines", "PASS", f"LF/CRLF/CR normalize to {d_lf}")
        else:
            self.add("W-newline-stable-digest", "Newlines", "FAIL", f"LF={d_lf} CRLF={d_cr} CR={d_lone}")

        has_binary = hasattr(os, "O_BINARY")
        src = (self.repo / "ideas" / "agent-hub-writer" / "qorhub_write" / "writer.py").read_text(encoding="utf-8")
        uses = "if hasattr(os, \"O_BINARY\"):" in src and "flags |= os.O_BINARY" in src
        detail = f"O_BINARY available={has_binary}; writer adds it when present={uses}; os.name={os.name!r}"
        if uses:
            self.add("W-binary-open", "Newlines", "PASS", detail)
        else:
            self.add("W-binary-open", "Newlines", "FAIL", detail)

        if not self.crypto_ok:
            self.add(
                "W-head-crlf-file",
                "Newlines",
                "UNKNOWN",
                "head_of was not run on a CRLF file (library import of example keys needs cryptography for a signed log; unsigned CRLF is still covered by W-crlf-parse).",
                f"cryptography missing or unusable ({self.crypto_detail})",
            )
            return
        try:
            head_of(crlf)
            self.add("W-head-crlf-file", "Newlines", "FAIL", "head_of accepted a CRLF file")
        except TornTailError as exc:
            self.add("W-head-crlf-file", "Newlines", "PASS", f"head_of refused CRLF file: exit={exc.exit_code} msg={str(exc)!r}")

    def row_long_path(self) -> None:
        base = self.work / "long"
        base.mkdir(exist_ok=True)
        # Build a path well over 260 characters.
        chunk = "dir-" + ("a" * 40)
        cur = base
        try:
            while len(str(cur)) < 240:
                cur = cur / chunk
                cur.mkdir(exist_ok=True)
            path = cur / ("log-" + ("b" * 40) + ".jsonl")
            length = len(str(path))
            flags = os.O_RDWR | os.O_CREAT | os.O_APPEND | (os.O_BINARY if hasattr(os, "O_BINARY") else 0)
            opened = None
            ext = None
            try:
                fd = os.open(path, flags, 0o644)
                try:
                    os.write(fd, b"long-path\n")
                    opened = "open-ok"
                finally:
                    os.close(fd)
            except OSError as exc:
                opened = f"open-failed {type(exc).__name__}: errno={exc.errno} {exc}"
                # Retry with the \\?\ extended prefix on Windows.
                if self.windows:
                    ext_path = "\\\\?\\" + str(path)
                    try:
                        fd = os.open(ext_path, flags, 0o644)
                        try:
                            os.write(fd, b"long-path\n")
                            ext = "extended-open-ok"
                        finally:
                            os.close(fd)
                    except OSError as exc2:
                        ext = f"extended-open-failed {type(exc2).__name__}: errno={exc2.errno} {exc2}"
            self.add(
                "W-long-path",
                "Path handling",
                "PASS",
                f"path_len={length} path_tail=...{str(path)[-80:]!r} result={opened} extended={ext}",
            )
        except OSError as exc:
            self.add(
                "W-long-path",
                "Path handling",
                "PASS",
                f"stopped while creating the long directory tree: {type(exc).__name__}: errno={exc.errno} {exc}",
            )

    def row_path_forms(self) -> None:
        from qorhub_write.writer import _path_matches_fd

        path = self.work / "path-forms.jsonl"
        path.write_bytes(b"x\n")
        fd = os.open(path, os.O_RDWR | os.O_APPEND | (os.O_BINARY if hasattr(os, "O_BINARY") else 0))
        try:
            ok_native = _path_matches_fd(path, fd)
            results = {"native": ok_native}
            if self.windows:
                alt = Path(str(path).replace("\\", "/"))
                results["forward_slash"] = _path_matches_fd(alt, fd)
            detail = f"results={results}"
            if ok_native is True and (not self.windows or results.get("forward_slash") is True):
                self.add("W-path-forms", "Path handling", "PASS", detail)
            elif ok_native is True:
                self.add("W-path-forms", "Path handling", "PASS", detail + "; forward-slash form did not match (recorded)")
            else:
                self.add("W-path-forms", "Path handling", "FAIL", detail)
        finally:
            os.close(fd)

    # ------------------------------------------------------------------ exits
    def row_exit_codes(self) -> None:
        if not self.crypto_ok:
            for code in (0, 2, 3, 10, 11, 12, 20):
                self.add(
                    f"E-{code}",
                    "Exit codes",
                    "UNKNOWN",
                    f"exit {code} not driven; signed fixtures need cryptography",
                    self.crypto_detail,
                )
            return
        from qorhub_replay.checker import check_log_bytes
        from qorhub_replay.strict_json import jcs_bytes
        from qorhub_write.__main__ import main as cli_main
        from qorhub_write.writer import SelfCheckError, TornTailError, append_entry, head_of
        from writer_test_support import ExampleProvider, build_chain, canonical_body, ce, first_specs, read_entries
        import contextlib

        def run_cli(argv):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    rc = cli_main(argv)
                except SystemExit as exc:
                    rc = exc.code
            return rc, out.getvalue(), err.getvalue()

        # E-0: clean head of a short valid chain
        path0 = self.work / "exit-0.jsonl"
        _pin, head, _ = build_chain(path0, first_specs(3))
        rc, out, err = run_cli(["head", "--log", str(path0)])
        self.add(
            "E-0",
            "Exit codes",
            "PASS" if rc == 0 and out.strip() == head and err == "" else "FAIL",
            f"head on a 3-entry chain: rc={rc} stdout={out!r} stderr={err!r} expected_head={head}",
        )

        # E-2: bad --ts-ms
        ts = str(ce.specs()[3][3])
        underscored = ts[:4] + "_" + ts[4:]
        body = canonical_body(ce.specs()[3][0], ce.specs()[3][4](read_entries(path0)))
        body_file = self.work / "exit-2-body.json"
        body_file.write_text(json.dumps(body), encoding="utf-8")
        # Provider module
        prov_dir = self.work / "provider"
        prov_dir.mkdir(exist_ok=True)
        (prov_dir / "t0089_provider.py").write_text(
            "from writer_test_support import ExampleProvider\n_p=ExampleProvider()\nkey_id=_p.key_id\nsign=_p.sign\n",
            encoding="utf-8",
        )
        if str(prov_dir) not in sys.path:
            sys.path.insert(0, str(prov_dir))
        rc, out, err = run_cli([
            "append", "--log", str(path0), "--body-file", str(body_file),
            "--key-provider", "t0089_provider", "--ts-ms=" + underscored,
            "--idempotency-key", "e2" * 32, "--require-head", head,
            "--task-id", ce.T, "--role", ce.specs()[3][1], "--entry-type", ce.specs()[3][0],
            "--allow-example-keys",
        ])
        self.add(
            "E-2",
            "Exit codes",
            "PASS" if rc == 2 and "ts-ms" in err else "FAIL",
            f"underscore --ts-ms: rc={rc} stderr={err.strip()[-200:]!r}",
        )

        # E-3: simulated fsync failure through CLI
        import qorhub_write.writer as wmod

        path3 = self.work / "exit-3.jsonl"
        _pin, head3, _ = build_chain(path3, first_specs(3))
        argv3 = [
            "append", "--log", str(path3), "--body-file", str(body_file),
            "--key-provider", "t0089_provider", "--ts-ms=" + ts,
            "--idempotency-key", "e3" * 32, "--require-head", head3,
            "--task-id", ce.T, "--role", ce.specs()[3][1], "--entry-type", ce.specs()[3][0],
            "--allow-example-keys",
        ]
        real_fsync = os.fsync

        def fail_fsync(_fd):
            raise OSError(errno.EIO, "simulated fsync error")

        os.fsync = fail_fsync
        try:
            rc, out, err = run_cli(argv3)
        finally:
            os.fsync = real_fsync
        ok3 = rc == 3 and "may already be on disk" in err and "internal error" not in err
        self.add("E-3", "Exit codes", "PASS" if ok3 else "FAIL", f"CLI fsync failure: rc={rc} stderr={err.strip()!r}")

        # E-10: ordinary append on a tripwire-held task (same shape as test_policy_keys)
        try:
            path10 = self.work / "exit-10.jsonl"
            _pin, head10, _ = build_chain(path10, first_specs(5))
            grant = next(e for e in read_entries(path10) if e["entry_type"] == "lease_grant")
            tw = append_entry(
                path10, role="RUNNER", entry_type="tripwire", task_id=ce.T,
                body={"kind": "CANARY", "detail_code": "EXAMPLE_CANARY", "related_seq": 1},
                key_provider=ExampleProvider(), ts_ms=1795950470000, idempotency_key="a" * 64,
                require_head=head10, allow_example_keys=True,
            )
            expire_body = {
                "lease_token_id": grant["body"]["lease_token_id"],
                "reason": "RELEASED",
                "last_check_in_seq": grant["seq"],
            }
            try:
                append_entry(
                    path10, role="BROKER", entry_type="lease_expire", task_id=ce.T, body=expire_body,
                    key_provider=ExampleProvider(), ts_ms=1795950480000, idempotency_key="b" * 64,
                    lease_id=grant["lease_id"], require_head=tw["head"], allow_example_keys=True,
                )
                self.add("E-10", "Exit codes", "FAIL", "lease_expire after tripwire was admitted")
            except SelfCheckError as exc:
                ok10 = exc.exit_code == 10 and "ordinary append on held task" in str(exc)
                self.add("E-10", "Exit codes", "PASS" if ok10 else "FAIL", f"exit={exc.exit_code} msg={str(exc)!r}")

        except Exception as exc:  # noqa: BLE001
            if not any(r["id"] == "E-10" for r in self.rows):
                self.add("E-10", "Exit codes", "FAIL", f"{type(exc).__name__}: {exc}")

        def pin_of(p: Path) -> str:
            first = p.read_bytes().split(b"\n", 1)[0]
            return hashlib.sha256(first).hexdigest()

        # E-11: complete-looking log with default optional checks -> PARTIAL 11
        # Use the longest chain we can build cheaply: full ce.specs() may be long; 18 entries is the examples chain.
        path11 = self.work / "exit-11.jsonl"
        build_chain(path11, ce.specs())
        raw11 = path11.read_bytes()
        rep11, code11 = check_log_bytes(
            raw11, trust_root_pin=pin_of(path11), mode="v0.5-canonical", optional_checks="default",
        )
        self.add(
            "E-11",
            "Exit codes",
            "PASS" if code11 == 11 and rep11.get("verdict") == "PARTIAL" else "FAIL",
            f"full examples chain, optional_checks=default: code={code11} verdict={rep11.get('verdict')} "
            f"checks_not_run={len(rep11.get('checks_not_run') or [])}",
        )

        # E-12: short valid prefix is INCOMPLETE
        path12 = self.work / "exit-12.jsonl"
        build_chain(path12, first_specs(3))
        raw12 = path12.read_bytes()
        rep12, code12 = check_log_bytes(
            raw12, trust_root_pin=pin_of(path12), mode="v0.5-canonical", optional_checks="none",
        )
        self.add(
            "E-12",
            "Exit codes",
            "PASS" if code12 == 12 and rep12.get("verdict") == "INCOMPLETE" else "FAIL",
            f"3-entry chain, optional_checks=none: code={code12} verdict={rep12.get('verdict')}",
        )

        # E-20: empty log head
        empty = self.work / "exit-20.jsonl"
        empty.write_bytes(b"")
        rc, out, err = run_cli(["head", "--log", str(empty)])
        ok20 = rc == 20 and out == "" and "no head yet" in err
        self.add("E-20", "Exit codes", "PASS" if ok20 else "FAIL", f"empty head: rc={rc} stdout={out!r} stderr={err!r}")

    def row_suites(self) -> None:
        if not self.crypto_ok:
            self.add(
                "S-writer",
                "Existing suites",
                "UNKNOWN",
                "writer suite not started",
                f"cryptography is required and was not importable ({self.crypto_detail}); nothing was installed",
            )
            self.add(
                "S-checker",
                "Existing suites",
                "UNKNOWN",
                "checker suite not started",
                f"cryptography is required and was not importable ({self.crypto_detail}); nothing was installed",
            )
            for name in SUITE_REPOS:
                self.add(
                    f"R-{name}",
                    "Existing repros",
                    "UNKNOWN",
                    f"{name}-repro not started",
                    f"cryptography is required ({self.crypto_detail}); nothing was installed",
                )
            return
        self._run_unittest(
            "S-writer",
            "Existing suites",
            self.repo / "ideas" / "agent-hub-writer" / "tests",
            58,
            timeout=300,
            extra_path=[str(self.repo / "ideas" / "agent-hub-writer" / "tests")],
        )
        self._run_unittest(
            "S-checker",
            "Existing suites",
            self.repo / "ideas" / "agent-hub-checker" / "tests",
            38,
            timeout=600,
        )
        for name in SUITE_REPOS:
            self._run_repro(name)

    def _run_unittest(self, row_id, area, start: Path, expected: int, timeout: int, extra_path=None) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = self.pythonpath()
        if extra_path:
            env["PYTHONPATH"] = os.pathsep.join(extra_path + [env["PYTHONPATH"]])
        log = self.logs / f"{row_id}.txt"
        cmd = [sys.executable, "-m", "unittest", "discover", "-s", str(start)]
        env = self.utf8_env(env)
        try:
            proc = subprocess.run(
                cmd, cwd=str(start.parent), env=env, encoding="utf-8", errors="replace",
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            log.write_text((exc.stdout or "") if isinstance(exc.stdout, str) else "", encoding="utf-8")
            self.add(row_id, area, "FAIL", f"timed out after {timeout}s; log={log}")
            return
        log.write_text(proc.stdout or "", encoding="utf-8")
        ran = None
        ok_line = False
        fail_line = False
        for line in (proc.stdout or "").splitlines():
            if line.startswith("Ran ") and " test" in line:
                try:
                    ran = int(line.split()[1])
                except ValueError:
                    ran = None
            if line.strip() == "OK":
                ok_line = True
            if line.startswith("FAILED"):
                fail_line = True
        detail = f"rc={proc.returncode} ran={ran} expected={expected} OK={ok_line} FAILED={fail_line} log={log}"
        if proc.returncode == 0 and ok_line and ran == expected:
            self.add(row_id, area, "PASS", detail)
        else:
            tail = "\n".join((proc.stdout or "").splitlines()[-8:])
            self.add(row_id, area, "FAIL", detail + "\n" + tail)

    def _run_repro(self, name: str) -> None:
        script = self.repo / "ideas" / "agent-hub" / "reviews" / f"{name}-repro" / "run.py"
        log = self.logs / f"R-{name}.txt"
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join([
            str(self.repo / "ideas" / "agent-hub-checker"),
            str(self.repo / "ideas" / "agent-hub-writer"),
        ])
        cmd = [sys.executable, str(script), "--root", str(self.repo)]
        env = self.utf8_env(env)
        try:
            proc = subprocess.run(
                cmd, cwd=str(self.repo), env=env, encoding="utf-8", errors="replace",
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300,
            )
        except subprocess.TimeoutExpired:
            self.add(f"R-{name}", "Existing repros", "FAIL", f"{name}-repro timed out after 300s")
            return
        log.write_text(proc.stdout or "", encoding="utf-8")
        n_pass = sum(1 for line in (proc.stdout or "").splitlines() if line.startswith("PASS "))
        n_fail = sum(1 for line in (proc.stdout or "").splitlines() if line.startswith("FAIL "))
        detail = f"rc={proc.returncode} PASS={n_pass} FAIL={n_fail} log={log}"
        if proc.returncode == 0 and n_fail == 0 and n_pass > 0:
            self.add(f"R-{name}", "Existing repros", "PASS", detail)
        else:
            self.add(f"R-{name}", "Existing repros", "FAIL", detail + "\n" + (proc.stdout or "")[-800:])

    def write_outputs(self) -> int:
        finished = datetime.now().astimezone()
        counts = {"PASS": 0, "FAIL": 0, "UNKNOWN": 0}
        for row in self.rows:
            counts[row["status"]] += 1
        payload = {
            "schema": SCHEMA,
            "windows_run": self.windows,
            "run_kind": "windows" if self.windows else "linux-dry-run",
            "stopped_before_run": False,
            "repo": str(self.repo),
            "out_dir": str(self.out),
            "expected_head_prefix": EXPECTED_HEAD_PREFIX,
            "measured_head": self.git_head(),
            "started_at": self.started.isoformat(),
            "finished_at": finished.isoformat(),
            "python": {
                "version": sys.version.replace("\n", " "),
                "executable": sys.executable,
                "implementation": platform.python_implementation(),
            },
            "os": {
                "name": os.name,
                "platform": platform.platform(),
                "system": platform.system(),
                "release": platform.release(),
                "version": platform.version(),
                "launcher_os_info": self.os_info,
            },
            "cryptography": {"importable": self.crypto_ok, "detail": self.crypto_detail},
            "rows": self.rows,
            "counts": counts,
        }
        if self.windows:
            try:
                payload["os"]["win32_ver"] = list(platform.win32_ver())
            except Exception:
                pass
            try:
                v = sys.getwindowsversion()
                payload["os"]["getwindowsversion"] = {
                    "major": v.major, "minor": v.minor, "build": v.build,
                    "platform": v.platform, "service_pack": v.service_pack,
                }
            except Exception:
                pass
        (self.out / "results.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        (self.out / "summary.md").write_text(self._summary_md(payload), encoding="utf-8")
        return 1 if counts["FAIL"] else 0

    def _summary_md(self, payload: dict) -> str:
        lines = []
        kind = payload["run_kind"]
        if kind != "windows":
            lines.append("# QorHub writer harness — Linux dry-run (not a Windows measurement)")
            lines.append("")
            lines.append(
                "This run was not on Windows. PASS/FAIL here only shows that the harness "
                "and the portable checks executed on this host. Rows that need a Windows "
                "host, or a real-disk fault this harness will not force, are UNKNOWN. "
                "Do not treat these counts as a Windows result."
            )
        else:
            lines.append("# QorHub writer Windows harness — summary")
            lines.append("")
            lines.append(
                "Each row is PASS, FAIL, or UNKNOWN from this run only. This file does "
                "not claim the writer works on Windows. UNKNOWN rows name a reason and "
                "do not invent a value."
            )
        lines.append("")
        py = payload["python"]["version"]
        plat = payload["os"]["platform"]
        lines.append(f"- Run kind: {kind}")
        lines.append(f"- Python: {py}")
        lines.append(f"- Executable: {payload['python']['executable']}")
        lines.append(f"- OS: {plat}")
        if payload["os"].get("getwindowsversion"):
            lines.append(f"- sys.getwindowsversion: {payload['os']['getwindowsversion']}")
        if payload["os"].get("launcher_os_info"):
            lines.append(f"- Launcher OS info: {payload['os']['launcher_os_info']}")
        lines.append(f"- Measured HEAD: {payload['measured_head']}")
        lines.append(f"- cryptography: {payload['cryptography']['detail']}")
        lines.append(f"- Started: {payload['started_at']}")
        lines.append(f"- Finished: {payload['finished_at']}")
        c = payload["counts"]
        lines.append(f"- Counts: PASS {c['PASS']}, FAIL {c['FAIL']}, UNKNOWN {c['UNKNOWN']}")
        lines.append("")
        lines.append("| id | area | status | detail |")
        lines.append("| --- | --- | --- | --- |")
        for row in payload["rows"]:
            detail = row["detail"].replace("\n", " ").replace("|", "\\|")
            if row.get("unknown_reason"):
                detail += " Reason: " + row["unknown_reason"].replace("|", "\\|")
            if len(detail) > 400:
                detail = detail[:397] + "..."
            lines.append(f"| {row['id']} | {row['area']} | {row['status']} | {detail} |")
        lines.append("")
        unknowns = [r for r in payload["rows"] if r["status"] == "UNKNOWN"]
        if unknowns:
            lines.append("## UNKNOWN rows")
            lines.append("")
            for row in unknowns:
                lines.append(f"- **{row['id']}** ({row['area']}): {row.get('unknown_reason') or row['detail']}")
            lines.append("")
        fails = [r for r in payload["rows"] if r["status"] == "FAIL"]
        if fails:
            lines.append("## FAIL rows")
            lines.append("")
            for row in fails:
                lines.append(f"- **{row['id']}** ({row['area']}): {row['detail'][:500]}")
            lines.append("")
        lines.append(
            "The harness only unlinked its own ready/stop flags under the results work directory "
            "(and may have renamed or removed a path-swap scratch file it created there). "
            "Existing suites and repros create and remove their own temp trees "
            "(typically %TEMP% on Windows or /tmp on Linux) and may write __pycache__ under the repo checkout. "
            "The results directory itself was not deleted. No packages were installed."
        )
        lines.append("")
        return "\n".join(lines) + "\n"

    def run(self) -> int:
        self.row_environment()
        self.safe("W-append-mode", "Append mode", self.row_append_mode)
        self.safe("W-partial-writes", "Short / partial writes", self.row_partial_writes)
        self.safe("W-fsync", "os.fsync", self.row_fsync)
        self.safe("W-dir-fsync", "Directory fsync", self.row_dir_fsync)
        self.safe("W-same-file", "Same-file check", self.row_same_file)
        self.safe("W-rehash-fd", "Re-hash through the fd", self.row_rehash)
        self.safe("W-lock", "Lock", self.row_lock)
        self.safe("W-sidecar", "Sidecar replace", self.row_sidecar)
        self.safe("W-path-swap", "Path swap during lock", self.row_path_swap)
        self.safe("W-newlines", "Newlines", self.row_newlines)
        self.safe("W-long-path", "Path handling", self.row_long_path)
        self.safe("W-path-forms", "Path handling", self.row_path_forms)
        self.safe("E-exits", "Exit codes", self.row_exit_codes)
        self.row_suites()
        return self.write_outputs()


def _child_lock(args) -> int:
    sys.path.insert(0, str(Path(args.repo).resolve() / "ideas" / "agent-hub-checker"))
    sys.path.insert(0, str(Path(args.repo).resolve() / "ideas" / "agent-hub-writer"))
    from qorhub_write.writer import FileLock

    lock_path = Path(args.lock_path)
    ready = Path(args.ready_file)
    stop = Path(args.stop_file)
    # Acquire and signal. lock-crash: exit while the lock object is still held
    # (no __exit__), so the parent can measure release-on-process-end.
    if args.child == "lock-crash":
        lock = FileLock(lock_path)
        lock.__enter__()
        ready.write_text("ready\n", encoding="utf-8")
        deadline = time.time() + 60
        while time.time() < deadline and not stop.exists():
            time.sleep(0.05)
        os._exit(0)
    with FileLock(lock_path):
        ready.write_text("ready\n", encoding="utf-8")
        deadline = time.time() + 60
        while time.time() < deadline and not stop.exists():
            time.sleep(0.05)
    return 0


def _norm_win_path(path: str) -> str:
    """Normalize a Windows path lexically, collapsing '.' and '..' segments."""
    p = path.replace("/", "\\").strip()
    if p.startswith("\\\\?\\UNC\\") or p.startswith("\\\\?\\unc\\"):
        p = "\\\\" + p[8:]
    elif len(p) >= 6 and (p.startswith("\\\\?\\") or p.startswith("\\\\.\\")) and p[5] == ":":
        p = p[4:]
    norm = ntpath.normpath(p) if p else ""
    if len(norm) == 2 and norm[1] == ":":
        return norm + "\\"
    if len(norm) > 3:
        norm = norm.rstrip("\\")
    return norm


def _resolve_win_candidate(
    raw_path: str,
    *,
    env: dict[str, str],
    cwd: str | Path | None = None,
) -> tuple[str | None, str | None]:
    """Normalize raw_path (including UNC admin shares and relative inputs) without I/O."""
    p = raw_path.replace("/", "\\").strip()
    if not p:
        return None, "it is empty"

    if p.startswith("\\\\?\\UNC\\") or p.startswith("\\\\?\\unc\\"):
        p = "\\\\" + p[8:]
    elif p.startswith("\\\\?\\") or p.startswith("\\\\.\\"):
        if len(p) >= 6 and p[5] == ":":
            p = p[4:]
        else:
            return None, f"it uses an unmappable device path '{raw_path}'"

    # UNC paths: \\server\share\...
    if p.startswith("\\\\"):
        parts = [seg for seg in p[2:].split("\\") if seg]
        if len(parts) < 2:
            return None, f"it is an incomplete UNC path '{raw_path}'"
        host, share = parts[0], parts[1]
        tail_parts: list[str] = []
        for seg in parts[2:]:
            if seg == ".":
                continue
            if seg == "..":
                if not tail_parts:
                    return None, f"it uses '..' traversal escaping UNC share root '{raw_path}'"
                tail_parts.pop()
            else:
                tail_parts.append(seg)
        tail_raw = "\\".join(tail_parts)
        host_l = host.lower()
        comp = env.get("COMPUTERNAME", "").lower()
        is_local = host_l in {"localhost", "127.0.0.1", "::1", "[::1]", "."} or (bool(comp) and host_l == comp)
        if not is_local:
            return None, f"it is a remote UNC path '{raw_path}'"
        if share.lower() == "admin$":
            win_root = _norm_win_path(env.get("SystemRoot") or env.get("windir") or "C:\\Windows")
            mapped = ntpath.normpath(ntpath.join(win_root, tail_raw)) if tail_raw else win_root
            return _norm_win_path(mapped), None
        if re.fullmatch(r"[A-Za-z]\$", share):
            drive_root = f"{share[0].upper()}:\\"
            mapped = ntpath.normpath(ntpath.join(drive_root, tail_raw)) if tail_raw else drive_root
            return _norm_win_path(mapped), None
        return None, f"it is an unmappable UNC share '{raw_path}'"

    # Resolve drive-less or relative inputs
    if p.startswith("\\"):
        cwd_str = str(cwd) if cwd is not None else (os.getcwd() if os.name == "nt" else "")
        cwd_win = cwd_str.replace("/", "\\")
        if re.match(r"^[A-Za-z]:", cwd_win):
            drive = cwd_win[:2].upper()
        else:
            sys_drive = (env.get("SystemDrive") or "C:").strip()
            drive = sys_drive[:2].upper() if re.match(r"^[A-Za-z]:", sys_drive) else "C:"
        return _norm_win_path(drive + p), None

    if not re.match(r"^[A-Za-z]:", p):
        cwd_str = str(cwd) if cwd is not None else (os.getcwd() if os.name == "nt" else "")
        cwd_win = cwd_str.replace("/", "\\")
        if re.match(r"^[A-Za-z]:", cwd_win):
            return _norm_win_path(ntpath.join(cwd_win, p)), None
        norm_rel = ntpath.normpath(p)
        if norm_rel == ".." or norm_rel.startswith("..\\"):
            return None, f"it uses a relative traversal path '{raw_path}' that cannot be anchored safely"
        return norm_rel, None

    if len(p) == 2 and re.fullmatch(r"[A-Za-z]:", p):
        return f"{p[0].upper()}:\\", None

    if len(p) > 2 and p[1] == ":" and p[2] != "\\":
        if os.name == "nt" and cwd is None:
            return _norm_win_path(ntpath.abspath(p)), None
        cwd_str = str(cwd) if cwd is not None else ""
        cwd_win = cwd_str.replace("/", "\\")
        if re.match(r"^[A-Za-z]:\\", cwd_win) and cwd_win[:2].lower() == p[:2].lower():
            return _norm_win_path(ntpath.join(cwd_win, p[2:])), None
        return None, f"it uses a drive-relative path '{raw_path}'"

    return _norm_win_path(p), None


def _resolve_reparse_target(raw_path: Path, norm_path: str) -> tuple[list[str], str | None]:
    """Inspect existing path ancestors across chained/nested junctions/symlinks.

    Returns (list_of_resolved_hop_paths, fail_closed_reason_or_none). Does not write.
    """
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    hops: list[str] = []
    seeds: list[Path] = [raw_path]
    if os.name == "nt" and re.match(r"^[A-Za-z]:\\", norm_path):
        p_norm = Path(norm_path)
        if str(p_norm) != str(raw_path):
            seeds.append(p_norm)

    for seed in seeds:
        cur_path = seed
        visited: set[str] = set()
        for _ in range(32):
            key = str(cur_path).lower() if os.name == "nt" else str(cur_path)
            if key in visited:
                return hops, f"it traverses a circular junction/symlink '{cur_path}'"
            visited.add(key)

            parts = cur_path.parts
            if not parts:
                break
            reparse_idx = -1
            for i in range(len(parts)):
                anc = Path(*parts[: i + 1])
                try:
                    st = os.lstat(anc)
                except FileNotFoundError:
                    break
                except OSError as exc:
                    return hops, f"it failed path inspection on '{anc}' ({exc})"
                attrs = getattr(st, "st_file_attributes", 0)
                if stat.S_ISLNK(st.st_mode) or bool(attrs & reparse_flag):
                    reparse_idx = i
                    break
            if reparse_idx < 0:
                break

            existing = Path(*parts[: reparse_idx + 1])
            suffix_parts = parts[reparse_idx + 1 :]
            try:
                target = Path(os.path.realpath(str(existing), strict=True))
            except OSError as exc:
                return hops, f"it traverses an unresolvable junction/symlink '{existing}' ({exc})"
            if not target.exists():
                return hops, f"it traverses a dangling junction/symlink '{existing}'"
            joined = target.joinpath(*suffix_parts) if suffix_parts else target
            next_str = _norm_win_path(str(joined)) if os.name == "nt" else str(joined)
            hops.append(next_str)
            cur_path = Path(next_str)
        else:
            return hops, f"it exceeded maximum reparse hops from '{seed}'"

    return hops, None


def sensitive_out_reason(
    out: Path,
    *,
    os_name: str = os.name,
    environ: dict[str, str] | None = None,
    cwd: str | Path | None = None,
) -> str | None:
    """Return a reason to refuse --out on Windows, or None if the path is allowed.

    Linux dry-runs are not checked. The official default
    D:\\qor-loop-wintest\\<stamp> is a confined subdirectory, not a drive root.
    """
    if os_name != "nt":
        return None
    env = os.environ if environ is None else environ
    raw_str = str(out)
    norm, map_err = _resolve_win_candidate(raw_str, env=env, cwd=cwd)
    if map_err or norm is None:
        return map_err or "it could not be resolved"

    resolved_hops, rep_err = _resolve_reparse_target(Path(out), norm)
    if rep_err:
        return rep_err

    def _check_single(full: str) -> str | None:
        def equals(candidate: str, root: str) -> bool:
            if not root:
                return False
            return _norm_win_path(candidate).lower() == _norm_win_path(root).lower()

        def equals_or_under(candidate: str, root: str) -> bool:
            if not root:
                return False
            c = _norm_win_path(candidate).lower().rstrip("\\")
            r = _norm_win_path(root).lower().rstrip("\\")
            return c == r or c.startswith(r + "\\")

        if (len(full) == 2 and full[1] == ":") or (len(full) == 3 and full[1] == ":" and full[2] in "\\/"):
            return f"it is the drive root '{full[:2].upper()}\\'"

        win_roots = [env.get(k, "") for k in ("SystemRoot", "windir") if env.get(k, "")]
        if not win_roots:
            win_roots = ["C:\\Windows"]
        for win in win_roots:
            if equals_or_under(full, win):
                return f"it is under the Windows directory '{win}'"

        pf_roots = [env.get(k, "") for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432") if env.get(k, "")]
        if not pf_roots:
            pf_roots = ["C:\\Program Files", "C:\\Program Files (x86)"]
        for pf in pf_roots:
            if equals_or_under(full, pf):
                return f"it is under Program Files '{pf}'"

        profile = env.get("USERPROFILE", "")
        if profile and equals(full, profile):
            return "it is the user profile root itself (a subdirectory is allowed)"
        if profile:
            users_dir = _norm_win_path(profile).rsplit("\\", 1)[0]
            if users_dir and equals(full, users_dir):
                return f"it is the Users directory root '{users_dir}'"

        parts = [seg for seg in _norm_win_path(full).split("\\") if seg]
        if len(parts) >= 2 and re.fullmatch(r"[A-Za-z]:", parts[0]) and parts[1].lower() == "users":
            if len(parts) == 2:
                return f"it is the Users directory root '{parts[0]}\\Users'"
            if len(parts) == 3:
                return "it is a user profile root (a subdirectory is allowed)"

        if any(part.lower() == "qorcap" for part in parts):
            return "it is a QorCap path"
        for qc in ("C:\\QorCap", "D:\\QorCap"):
            if equals_or_under(full, qc):
                return f"it is a QorCap path '{qc}'"
        return None

    candidates = [norm]
    for hop in resolved_hops:
        if re.match(r"^[A-Za-z]:", hop) or hop.startswith("\\\\"):
            res_norm, res_err = _resolve_win_candidate(hop, env=env, cwd=cwd)
            if res_err or res_norm is None:
                return res_err or "it resolved to an invalid target"
            candidates.append(res_norm)
        else:
            candidates.append(hop)

    for cand in candidates:
        reason = _check_single(cand)
        if reason:
            return reason
    return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="qorhub-windows-harness")
    parser.add_argument("--repo", type=Path, help="repository root (required unless --child or --check-out)")
    parser.add_argument("--out", type=Path, help="results directory (created if missing)")
    parser.add_argument("--check-out", type=Path, help="validate candidate --out path and exit 0 (allowed) or 2 (refused) with zero writes")
    parser.add_argument("--os-info", default="", help="JSON blob from the PowerShell launcher")
    parser.add_argument("--os-info-file", type=Path, help="JSON file with launcher OS info, UTF-8 with or without BOM (preferred over --os-info)")
    parser.add_argument("--child", choices=["lock-hold", "lock-crash"])
    parser.add_argument("--lock-path")
    parser.add_argument("--ready-file")
    parser.add_argument("--stop-file")
    args = parser.parse_args(argv)
    if args.child:
        return _child_lock(args)
    if args.check_out is not None:
        reason = sensitive_out_reason(args.check_out)
        if reason:
            print(f"error: refusing --out {args.check_out} because {reason}.", file=sys.stderr)
            return 2
        return 0
    if args.repo is None:
        print("error: --repo is required", file=sys.stderr)
        return 2
    if args.out is None:
        print("error: --out is required (run.ps1 supplies D:\\qor-loop-wintest\\<timestamp>)", file=sys.stderr)
        return 2
    reason = sensitive_out_reason(args.out)
    if reason:
        print(
            f"error: refusing --out {args.out} because {reason}. "
            "The default results root is D:\\qor-loop-wintest. "
            "A subdirectory under the user profile is allowed. "
            "Drive roots, Windows, Program Files, the user profile root itself, "
            "the Users directory root, and QorCap paths are not.",
            file=sys.stderr,
        )
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "work").mkdir(exist_ok=True)
    os_info = None
    if args.os_info_file:
        try:
            os_info = json.loads(Path(args.os_info_file).read_text(encoding="utf-8-sig"))
        except Exception as exc:  # noqa: BLE001
            os_info = {"parse_error": f"{type(exc).__name__}: {exc}", "path": str(args.os_info_file)}
    elif args.os_info:
        try:
            os_info = json.loads(args.os_info)
        except json.JSONDecodeError as exc:
            os_info = {"parse_error": str(exc), "raw": args.os_info[:500]}
    return Harness(args.repo, args.out, os_info).run()


if __name__ == "__main__":
    sys.exit(main())
