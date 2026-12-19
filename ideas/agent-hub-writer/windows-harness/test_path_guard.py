"""Pure-function path guard tests for windows-harness run.py (T-0101)."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parent


def _load_run_module():
    spec = importlib.util.spec_from_file_location("windows_harness_run", HARNESS_DIR / "run.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


RUN = _load_run_module()

FAKE_WIN_ENV = {
    "SystemRoot": r"C:\Windows",
    "windir": r"C:\Windows",
    "ProgramFiles": r"C:\Program Files",
    "ProgramFiles(x86)": r"C:\Program Files (x86)",
    "ProgramW6432": r"C:\Program Files",
    "USERPROFILE": r"C:\Users" "\\" r"Alice",
    "SystemDrive": "C:",
    "COMPUTERNAME": "MYTURNBOX",
}


class TestSensitiveOutReason(unittest.TestCase):
    def test_t0094_core_matrix(self):
        refuse = [
            r"C:",
            r"C:\\",
            r"D:\\",
            r"C:\Windows",
            r"C:\Windows\Temp",
            r"C:\Program Files",
            r"C:\Program Files (x86)\App",
            r"C:\Users" "\\" r"Alice",
            r"C:\Users",
            r"C:\QorCap",
            r"D:\QorCap\sub",
        ]
        for p in refuse:
            with self.subTest(refuse=p):
                self.assertIsNotNone(RUN.sensitive_out_reason(Path(p), os_name="nt", environ=FAKE_WIN_ENV))

        allow = [
            r"D:\qor-loop-wintest",
            r"D:\qor-loop-wintest\20261202-120000",
            r"C:\Users" "\\" r"Alice\qor-loop-wintest",
        ]
        for p in allow:
            with self.subTest(allow=p):
                self.assertIsNone(RUN.sensitive_out_reason(Path(p), os_name="nt", environ=FAKE_WIN_ENV))

    def test_dot_dot_collapse_and_relative_paths(self):
        refuse = [
            r"C:\Users" "\\" r"Alice\..\..\Windows",
            r"C:\Users" "\\" r"Alice\..\..\Windows\Temp",
            r"C:\Users" "\\" r"Alice\..\..\Users",
            r"C:\safe\..\QorCap\bin",
            r"C:\Users" "\\" r"Alice\sub\..",
        ]
        for p in refuse:
            with self.subTest(collapse_refuse=p):
                self.assertIsNotNone(RUN.sensitive_out_reason(Path(p), os_name="nt", environ=FAKE_WIN_ENV))

        # Relative inputs normalized against explicit Windows cwd (testable on Linux or Windows)
        self.assertIsNotNone(
            RUN.sensitive_out_reason(Path(r"..\..\Windows"), os_name="nt", environ=FAKE_WIN_ENV, cwd=r"C:\Users" "\\" r"Alice")
        )
        self.assertIsNone(
            RUN.sensitive_out_reason(Path("qor-loop-wintest"), os_name="nt", environ=FAKE_WIN_ENV, cwd=r"C:\Users" "\\" r"Alice")
        )
        # Unanchored traversal without Windows cwd fails closed
        self.assertIsNotNone(
            RUN.sensitive_out_reason(Path(r"..\..\Windows"), os_name="nt", environ=FAKE_WIN_ENV, cwd="/tmp/work")
        )

    def test_unc_admin_shares_and_remote_refusal(self):
        refuse = [
            r"\\localhost\C$\Windows",
            r"\\127.0.0.1\C$\Windows\Temp",
            r"\\localhost\ADMIN$",
            r"\\127.0.0.1\ADMIN$\System32",
            r"\\localhost\ADMIN$\..\safe\out",
            r"\\127.0.0.1\ADMIN$\foo\..\..\safe\out",
            r"\\::1\ADMIN$\..\safe\out",
            r"\\localhost\C$\..\safe\out",
            r"\\myturnbox\C$\Users\Alice\..\..\Windows",
            r"\\localhost\C$",
            r"\\localhost\C$\Users\Bob",
            r"\\localhost\C$\safe\..\QorCap\bin",
            r"\\fileserver\share\dir",
            r"\\otherbox\C$\Windows",
        ]
        for p in refuse:
            with self.subTest(unc_refuse=p):
                self.assertIsNotNone(RUN.sensitive_out_reason(Path(p), os_name="nt", environ=FAKE_WIN_ENV))

        self.assertIsNone(
            RUN.sensitive_out_reason(Path(r"\\localhost\D$\qor-loop-wintest"), os_name="nt", environ=FAKE_WIN_ENV)
        )
        self.assertIsNone(
            RUN.sensitive_out_reason(Path(r"\\localhost\D$\sub\..\qor-loop-wintest"), os_name="nt", environ=FAKE_WIN_ENV)
        )

    def test_cli_check_out_zero_writes(self):
        self.assertEqual(RUN.main(["--check-out", r"\\localhost\ADMIN$\..\safe\out"]), 2 if os.name == "nt" else 0)
        if os.name == "nt":
            self.assertEqual(RUN.main(["--check-out", r"D:\qor-loop-wintest"]), 0)

    def test_exact_qorcap_segment_and_other_user_profiles(self):
        # Distinct non-QorCap single segments remain allowed
        self.assertIsNone(RUN.sensitive_out_reason(Path(r"D:\QorCap Practice"), os_name="nt", environ=FAKE_WIN_ENV))
        self.assertIsNone(RUN.sensitive_out_reason(Path(r"D:\qorcap-data"), os_name="nt", environ=FAKE_WIN_ENV))
        # Exact segment (case-insensitive) after .. collapse refuses
        self.assertIsNotNone(RUN.sensitive_out_reason(Path(r"D:\safe\..\qOrCaP\run"), os_name="nt", environ=FAKE_WIN_ENV))

        # T-0094 Note 3: other users and empty USERPROFILE still refuse profile root / Users root
        self.assertIsNotNone(RUN.sensitive_out_reason(Path(r"C:\Users" "\\" r"Bob"), os_name="nt", environ=FAKE_WIN_ENV))
        self.assertIsNotNone(RUN.sensitive_out_reason(Path(r"C:\Users" "\\" r"Bob"), os_name="nt", environ={}))
        self.assertIsNotNone(RUN.sensitive_out_reason(Path(r"C:\Users"), os_name="nt", environ={}))
        self.assertIsNone(RUN.sensitive_out_reason(Path(r"C:\Users" "\\" r"Bob\qor-loop-wintest"), os_name="nt", environ={}))

    def test_posix_dry_run_unchecked(self):
        self.assertIsNone(RUN.sensitive_out_reason(Path("/tmp/wintest"), os_name="posix", environ={}))

    def test_reparse_junction_or_symlink_target_and_broken_link_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            safe_qorcap = base / "QorCap"
            safe_qorcap.mkdir()
            safe_allowed = base / "allowed-real"
            safe_allowed.mkdir()

            if os.name == "nt":
                # Real NTFS directory junctions inside temp dir (read-only on C:\Windows)
                junc_win = base / "junc-to-win"
                junc_hop1 = base / "junc-hop1"
                junc_qc = base / "junc-to-qorcap"
                junc_ok = base / "junc-to-allowed"
                junc_to_safe = base / "junc-to-safe"
                safe_container = base / "safe-container"
                safe_container.mkdir()
                nested_sub_win = safe_container / "sub-win"
                nested_sub_dangling = safe_container / "sub-dangling"
                dangling_tgt = base / "gone-nested"
                dangling_tgt.mkdir()
                junc_broken = base / "junc-to-missing"
                missing_target = base / "will-delete"
                missing_target.mkdir()

                for jpath, tgt in (
                    (junc_win, Path(r"C:\Windows")),
                    (junc_hop1, junc_win),
                    (junc_qc, safe_qorcap),
                    (junc_ok, safe_allowed),
                    (junc_to_safe, safe_container),
                    (nested_sub_win, Path(r"C:\Windows")),
                    (nested_sub_dangling, dangling_tgt),
                    (junc_broken, missing_target),
                ):
                    subprocess.run(["cmd", "/c", "mklink", "/J", str(jpath), str(tgt)], check=True, capture_output=True)
                missing_target.rmdir()
                dangling_tgt.rmdir()

                # Circular 2-hop NTFS junction
                cyc_a = base / "cyc-a"
                cyc_b = base / "cyc-b"
                cyc_b_tmp = base / "cyc-b-seed"
                cyc_b_tmp.mkdir()
                subprocess.run(["cmd", "/c", "mklink", "/J", str(cyc_a), str(cyc_b_tmp)], check=True, capture_output=True)
                cyc_b_tmp.rmdir()
                subprocess.run(["cmd", "/c", "mklink", "/J", str(cyc_b), str(cyc_a)], check=True, capture_output=True)
                subprocess.run(["cmd", "/c", "rmdir", str(cyc_a)], check=True, capture_output=True)
                subprocess.run(["cmd", "/c", "mklink", "/J", str(cyc_a), str(cyc_b)], check=True, capture_output=True)

                self.assertIsNotNone(RUN.sensitive_out_reason(junc_win / "Temp", os_name="nt", environ=FAKE_WIN_ENV))
                self.assertIsNotNone(RUN.sensitive_out_reason(junc_hop1 / "Temp", os_name="nt", environ=FAKE_WIN_ENV))
                self.assertIsNotNone(RUN.sensitive_out_reason(junc_to_safe / "sub-win" / "Temp", os_name="nt", environ=FAKE_WIN_ENV))
                self.assertIsNotNone(RUN.sensitive_out_reason(junc_to_safe / "sub-win" / "nonexist", os_name="nt", environ=FAKE_WIN_ENV))
                self.assertIsNotNone(RUN.sensitive_out_reason(junc_to_safe / "sub-dangling" / "out", os_name="nt", environ=FAKE_WIN_ENV))
                self.assertIsNotNone(RUN.sensitive_out_reason(junc_qc / "out", os_name="nt", environ=FAKE_WIN_ENV))
                self.assertIsNotNone(RUN.sensitive_out_reason(junc_broken / "out", os_name="nt", environ=FAKE_WIN_ENV))
                self.assertIsNotNone(RUN.sensitive_out_reason(cyc_a / "out", os_name="nt", environ=FAKE_WIN_ENV))
                # Junction to safe non-sensitive temp subdir is allowed
                self.assertIsNone(RUN.sensitive_out_reason(junc_ok / "sub", os_name="nt", environ=FAKE_WIN_ENV))

                # End-to-end run.ps1 -OutRoot refusal probe on chained junction -> temp QorCap (zero writes!)
                junc_qc_hop = base / "junc-qc-hop"
                subprocess.run(["cmd", "/c", "mklink", "/J", str(junc_qc_hop), str(junc_qc)], check=True, capture_output=True)
                ps_res = subprocess.run(
                    [
                        "powershell",
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(HARNESS_DIR / "run.ps1"),
                        "-OutRoot",
                        str(junc_qc_hop / "out"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(ps_res.returncode, 2, ps_res.stderr + ps_res.stdout)
                self.assertEqual(list(safe_qorcap.iterdir()), [], "run.ps1 wrote files before refusing!")
            else:
                # POSIX symlink approximation when running on Linux
                link_qc = base / "link-to-qorcap"
                link_qc.symlink_to(safe_qorcap, target_is_directory=True)
                link_hop1 = base / "link-hop1"
                link_hop1.symlink_to(link_qc, target_is_directory=True)
                link_broken = base / "link-broken"
                link_broken.symlink_to(base / "missing-target", target_is_directory=True)
                self.assertIsNotNone(RUN.sensitive_out_reason(link_qc / "out", os_name="nt", environ=FAKE_WIN_ENV))
                self.assertIsNotNone(RUN.sensitive_out_reason(link_hop1 / "out", os_name="nt", environ=FAKE_WIN_ENV))
                self.assertIsNotNone(RUN.sensitive_out_reason(link_broken / "out", os_name="nt", environ=FAKE_WIN_ENV))


if __name__ == "__main__":
    unittest.main()
