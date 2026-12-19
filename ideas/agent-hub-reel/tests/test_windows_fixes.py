"""Windows fix tests for M10 (SystemDrive pass-through), M11 (_load_registry rpartition), and CRLF preflight."""

from __future__ import annotations

import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from reel_test_support import (  # noqa: E402
    EXAMPLES,
    KP,
    REPO_ROOT,
    TempRepoMixin,
    git,
    preflight_no_crlf,
    read_example_bytes,
)
from qorhub_reel.__main__ import _load_registry, main as cli_main  # noqa: E402
from qorhub_reel.canon import jcs_bytes  # noqa: E402
from qorhub_reel.runner import _scrubbed_env, record  # noqa: E402
from qorhub_reel.script import load_script_bytes  # noqa: E402


def _run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli_main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class M10SystemDriveTests(TempRepoMixin, unittest.TestCase):
    def test_cli_adapter_clean_tree_and_no_literal_systemdrive_dir(self):
        s = load_script_bytes(read_example_bytes(EXAMPLES / "reel.script.cli.example.json"))
        work = self.tmp / "work"
        (work / "ideas").mkdir(parents=True)
        for d in ("agent-hub-reel", "agent-hub-checker"):
            shutil.copytree(
                REPO_ROOT / "ideas" / d,
                work / "ideas" / d,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
        git(work, "init", "-q", "-b", "main")
        git(work, "add", "-A")
        git(work, "commit", "-q", "-m", "snapshot")

        old_cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            manifest = record(
                s,
                repo_root=work,
                task_id="T-0162",
                repo="ConWan30/qor-loop",
                pr_number=None,
                base_sha="b" * 40,
                role="AUTHOR",
                agent="AG-MAIN",
                key_provider=KP,
                measure_timing=False,
            )
        finally:
            os.chdir(old_cwd)

        self.assertEqual([x["outcome"] for x in manifest["steps"]], ["OK", "OK", "REFUSED"])
        self.assertIs(manifest["runner"]["clean_tree"], True)
        self.assertFalse((work / "%SystemDrive%").exists(), "literal %SystemDrive% dir must not be created")

    def test_scrubbed_env_passes_systemdrive_only_and_stays_tight(self):
        saved = {k: os.environ.get(k) for k in ("SystemDrive", "SYSTEMDRIVE", "HTTPS_PROXY", "USERPROFILE")}
        os.environ["SystemDrive"] = "C:"
        os.environ["SYSTEMDRIVE"] = "C:"
        os.environ["HTTPS_PROXY"] = "http://127.0.0.1:9"
        os.environ["USERPROFILE"] = "C:\\Users" "\\example"
        try:
            env = _scrubbed_env()
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

        self.assertEqual(env.get("SystemDrive"), "C:")
        self.assertEqual(env.get("SYSTEMDRIVE"), "C:")
        self.assertNotIn("HTTPS_PROXY", env)
        self.assertNotIn("USERPROFILE", env)


class M11StateRegistrySpecTests(TempRepoMixin, unittest.TestCase):
    def test_load_registry_parses_three_required_specs(self):
        seen_paths = []
        fake_mod = SimpleNamespace(REGISTRY={"default": True}, REG={"custom": True})

        class _Loader:
            def exec_module(self, mod):
                return None

        def fake_spec(name, path):
            seen_paths.append(path)
            return SimpleNamespace(loader=_Loader())

        with (
            mock.patch("qorhub_reel.__main__.importlib.util.spec_from_file_location", side_effect=fake_spec),
            mock.patch("qorhub_reel.__main__.importlib.util.module_from_spec", return_value=fake_mod),
        ):
            self.assertEqual(_load_registry(r"C:\x\reg.py"), {"default": True})
            self.assertEqual(_load_registry(r"C:\x\reg.py:REGISTRY"), {"default": True})
            self.assertEqual(_load_registry("rel/reg.py:REG"), {"custom": True})

        self.assertEqual(seen_paths, [r"C:\x\reg.py", r"C:\x\reg.py", "rel/reg.py"])

    def test_load_registry_real_temp_files_and_cli(self):
        rel_dir = self.tmp / "rel"
        rel_dir.mkdir()
        reg_file = rel_dir / "reg.py"
        reg_file.write_text(
            "def ping(x):\n"
            "    return {'x': x}\n"
            "REGISTRY = {'ping': ping}\n"
            "REG = {'ping': lambda x: {'custom': x}}\n",
            encoding="utf-8",
        )

        # Bare path (includes Windows drive colon when on Windows) defaults to REGISTRY.
        reg_default = _load_registry(str(reg_file))
        self.assertIn("ping", reg_default)
        self.assertEqual(reg_default["ping"]("ok"), {"x": "ok"})

        # Explicit :REGISTRY after drive-letter path.
        reg_explicit = _load_registry(f"{reg_file}:REGISTRY")
        self.assertIn("ping", reg_explicit)
        self.assertEqual(reg_explicit["ping"]("ok"), {"x": "ok"})

        # Relative path with custom attribute :REG.
        old_cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            reg_rel = _load_registry("rel/reg.py:REG")
            self.assertIn("ping", reg_rel)
            self.assertEqual(reg_rel["ping"]("ok"), {"custom": "ok"})

            script_path = self.tmp / "state.script.json"
            script_path.write_bytes(
                jcs_bytes(
                    {
                        "schema": "qorhub.reel.script.v0",
                        "script_id": "m11-test.v0",
                        "adapter": "state",
                        "declares_guard": True,
                        "steps": [
                            {
                                "step_id": "call_ping",
                                "action": {"fn": "ping", "args": {"x": "hi"}},
                                "expect": "OK",
                                "observe": "value",
                                "normalize": [],
                            }
                        ],
                    }
                )
            )
            for idx, spec in enumerate((str(reg_file), f"{reg_file}:REGISTRY", "rel/reg.py:REG")):
                out_dir = self.tmp / f"out-{idx}"
                code, _, err = _run_cli(
                    "record",
                    "--script",
                    str(script_path),
                    "--repo",
                    str(self.repo),
                    "--task-id",
                    "T-0162",
                    "--base-sha",
                    "b" * 40,
                    "--role",
                    "AUTHOR",
                    "--agent",
                    "AG-MAIN",
                    "--state-registry",
                    spec,
                    "--no-timing",
                    "--out",
                    str(out_dir),
                )
                self.assertEqual(code, 0, f"{spec}: {err}")
        finally:
            os.chdir(old_cwd)


class CrlfPreflightTests(unittest.TestCase):
    def test_synthetic_crlf_temp_file_raises_clear_message(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "example.json"
            p.write_bytes(b'{"a":1}\r\n')
            with self.assertRaises(RuntimeError) as cm:
                read_example_bytes(p)
            self.assertIn("working tree has CRLF; re-checkout examples", str(cm.exception))
            with self.assertRaises(RuntimeError) as cm2:
                preflight_no_crlf(b"x\r\n", "synthetic")
            self.assertIn("working tree has CRLF; re-checkout examples", str(cm2.exception))

    def test_lf_temp_file_passes_preflight(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "example.json"
            p.write_bytes(b'{"a":1}\n')
            self.assertEqual(read_example_bytes(p), b'{"a":1}\n')


if __name__ == "__main__":
    unittest.main()
