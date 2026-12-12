"""Tests for compute_tree_sha (git parity + plain folder) and CLI subcommands."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from qorhub_contract.__main__ import main as cli_main
from qorhub_contract.constants import CONTRACT_BAD_TREE_SHA, VECTORS_MISMATCH, ContractError
from qorhub_contract.strict_jcs import jcs_bytes, parse_canonical_jcs_bytes
from qorhub_contract.tree import compute_git_tree_sha, compute_tree_sha

PACKAGE_ROOT = Path(__file__).resolve().parent.parent


def _run_git(cwd: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


class TreeAndCliTests(unittest.TestCase):
    def test_tree_sha_matches_git_and_plain_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            plain = tmp_path / "plain"
            repo.mkdir()

            (repo / "b.txt").write_bytes(b"hello\n")
            (repo / "a-dir").mkdir()
            (repo / "a-dir" / "nested.py").write_bytes(b"print(1)\n")
            # Directory name prefix edge case: "a-dir-2" vs "a-dir" ("a-dir/" sorts after "a-dir-2" in git!)
            (repo / "a-dir-2").write_bytes(b"file-with-dash\n")
            (repo / "contract.json").write_bytes(b'{"schema":"qorhub.contract.v0"}\n')

            # Copy plain folder BEFORE git init
            shutil.copytree(repo, plain)

            # Add __pycache__ and .pyc noise to plain folder (must be ignored)
            (plain / "__pycache__").mkdir()
            (plain / "__pycache__" / "nested.cpython-313.pyc").write_bytes(b"\x00\x01")
            (plain / "stray.pyc").write_bytes(b"\x00\x02")

            _run_git(repo, "init")
            _run_git(repo, "config", "core.autocrlf", "false")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "init")

            git_tree = _run_git(repo, "rev-parse", "HEAD^{tree}")
            self.assertEqual(compute_tree_sha(repo, exclude=()), git_tree)
            self.assertEqual(compute_tree_sha(plain, exclude=()), git_tree)

            # Excluding contract.json must match between repo and plain folder, and be stable when contract.json changes.
            sha_excl_repo = compute_tree_sha(repo)
            sha_excl_plain = compute_tree_sha(plain)
            self.assertEqual(sha_excl_repo, sha_excl_plain)
            self.assertNotEqual(sha_excl_repo, git_tree)

            (plain / "contract.json").write_bytes(b'{"changed":1}\n')
            self.assertEqual(compute_tree_sha(plain), sha_excl_repo)

            # Changing a tracked code file changes tree_sha
            (plain / "b.txt").write_bytes(b"changed\n")
            self.assertNotEqual(compute_tree_sha(plain), sha_excl_repo)

    def test_compute_git_tree_sha_route_1_matches_compute_tree_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            pkg = repo / "ideas" / "sample-pkg"
            (pkg / "sub").mkdir(parents=True)
            (pkg / "main.py").write_bytes(b"print('ok')\n")
            (pkg / "sub" / "helper.py").write_bytes(b"X = 1\n")
            (pkg / "contract.json").write_bytes(b'{"schema":"qorhub.contract.v0"}\n')
            (repo / "README.md").write_bytes(b"# root\n")

            _run_git(repo, "init")
            _run_git(repo, "config", "core.autocrlf", "false")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "pkg commit")
            commit_head = _run_git(repo, "rev-parse", "HEAD")

            route1_sha = compute_git_tree_sha(repo, commit_head, "ideas/sample-pkg")
            plain_sha = compute_tree_sha(pkg)
            self.assertEqual(route1_sha, plain_sha)
            self.assertNotEqual(route1_sha, _run_git(repo, "rev-parse", f"{commit_head}:ideas/sample-pkg"))

            # Including contract.json via exclude=() matches raw commit:path tree SHA
            self.assertEqual(
                compute_git_tree_sha(repo, commit_head, "ideas/sample-pkg", exclude=()),
                _run_git(repo, "rev-parse", f"{commit_head}:ideas/sample-pkg"),
            )

            # Nested exclude fails closed
            with self.assertRaises(ContractError) as ctx:
                compute_git_tree_sha(repo, commit_head, "ideas/sample-pkg", exclude=("sub/helper.py",))
            self.assertEqual(ctx.exception.code, CONTRACT_BAD_TREE_SHA)

    def test_compute_git_tree_sha_writes_zero_git_objects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            pkg = repo / "ideas" / "sample-pkg"
            (pkg / "sub").mkdir(parents=True)
            (pkg / "main.py").write_bytes(b"print('ok')\n")
            (pkg / "sub" / "helper.py").write_bytes(b"X = 1\n")
            (pkg / "contract.json").write_bytes(b'{"schema":"qorhub.contract.v0"}\n')

            _run_git(repo, "init")
            _run_git(repo, "config", "core.autocrlf", "false")
            _run_git(repo, "add", ".")
            _run_git(repo, "commit", "-m", "init")
            commit_head = _run_git(repo, "rev-parse", "HEAD")

            objects_dir = repo / ".git" / "objects"
            before_files = sorted(
                p.relative_to(objects_dir).as_posix()
                for p in objects_dir.rglob("*")
                if p.is_file()
            )
            sha_excl = compute_git_tree_sha(repo, commit_head, "ideas/sample-pkg")
            sha_full = compute_git_tree_sha(repo, commit_head, "ideas/sample-pkg", exclude=())
            after_files = sorted(
                p.relative_to(objects_dir).as_posix()
                for p in objects_dir.rglob("*")
                if p.is_file()
            )

            self.assertEqual(after_files, before_files)
            self.assertEqual(sha_excl, compute_tree_sha(pkg, exclude=("contract.json",)))
            self.assertEqual(sha_full, _run_git(repo, "rev-parse", f"{commit_head}:ideas/sample-pkg"))

    def test_tree_sha_missing_folder_raises(self) -> None:
        with self.assertRaises(ContractError) as ctx:
            compute_tree_sha(PACKAGE_ROOT / "does-not-exist-folder")
        self.assertEqual(ctx.exception.code, CONTRACT_BAD_TREE_SHA)

    def test_u0_self_contract_and_cli_subcommands(self) -> None:
        contract_path = PACKAGE_ROOT / "contract.json"
        self.assertTrue(contract_path.is_file(), "U0 contract.json must exist")

        env = os.environ.copy()
        env["PYTHONPATH"] = str(PACKAGE_ROOT)

        def run_cli(*args: str) -> subprocess.CompletedProcess[bytes]:
            return subprocess.run(
                [sys.executable, "-m", "qorhub_contract", *args],
                env=env,
                capture_output=True,
                check=False,
            )

        p_val = run_cli("validate", str(contract_path), "--check-tree", "--check-vectors")
        self.assertEqual(p_val.returncode, 0, msg=p_val.stderr.decode("utf-8", errors="replace"))
        val_json = parse_canonical_jcs_bytes(p_val.stdout.rstrip(b"\n"))
        self.assertTrue(val_json["ok"])
        self.assertEqual(val_json["package"], "qorhub-contract")
        self.assertEqual(
            val_json["checks_ran"],
            ["canonical_jcs", "schema", "tree_sha", "vectors_digest"],
        )
        self.assertEqual(val_json["checks_skipped"], [])

        p_val_min = run_cli("validate", str(contract_path))
        self.assertEqual(p_val_min.returncode, 0)
        val_min_json = parse_canonical_jcs_bytes(p_val_min.stdout.rstrip(b"\n"))
        self.assertEqual(val_min_json["checks_ran"], ["canonical_jcs", "schema"])
        self.assertEqual(val_min_json["checks_skipped"], ["tree_sha", "vectors_digest"])

        # S7: --non-canonical was removed and must exit non-zero
        p_non_canon = run_cli("validate", str(contract_path), "--non-canonical")
        self.assertEqual(p_non_canon.returncode, 2)

        # S7: run-vectors --pin none / empty --pin must fail closed non-zero with VECTORS_MISMATCH
        for bad_pin_arg in ("none", "NONE", ""):
            with self.subTest(bad_pin_arg=bad_pin_arg):
                p_skip_pin = run_cli("run-vectors", "--pin", bad_pin_arg)
                self.assertEqual(p_skip_pin.returncode, 1)
                pin_err = parse_canonical_jcs_bytes(p_skip_pin.stderr.rstrip(b"\n"))
                self.assertFalse(pin_err["ok"])
                self.assertEqual(pin_err["code"], VECTORS_MISMATCH)

        p_tree = run_cli("tree-sha", str(PACKAGE_ROOT))
        self.assertEqual(p_tree.returncode, 0)
        self.assertEqual(p_tree.stdout.decode("ascii").strip(), val_json["tree_sha"])

        p_map_ok = run_cli("map-verdict", str(contract_path), "0")
        self.assertEqual(p_map_ok.returncode, 0)
        self.assertEqual(p_map_ok.stdout.decode("ascii").strip(), "ACCEPT")

        p_map_bad = run_cli("map-verdict", str(contract_path), "77")
        self.assertEqual(p_map_bad.returncode, 1)
        err_json = parse_canonical_jcs_bytes(p_map_bad.stderr.rstrip(b"\n"))
        self.assertEqual(err_json["code"], "VERDICT_UNMAPPED_EXIT")

        p_vec1 = run_cli("run-vectors")
        p_vec2 = run_cli("run-vectors")
        self.assertEqual(p_vec1.returncode, 0)
        self.assertEqual(p_vec1.stdout, p_vec2.stdout)
        vec_json = parse_canonical_jcs_bytes(p_vec1.stdout.rstrip(b"\n"))
        self.assertTrue(vec_json["pin_match"])
        self.assertEqual(vec_json["passed"], vec_json["total"])

        # Direct in-process call smoke check (capture binary stdout cleanly)
        import io
        from unittest import mock

        buf = io.BytesIO()
        fake_stdout = io.TextIOWrapper(buf, encoding="utf-8")
        with mock.patch.object(sys, "stdout", fake_stdout):
            self.assertEqual(cli_main(["tree-sha", str(PACKAGE_ROOT)]), 0)
        self.assertEqual(buf.getvalue().decode("ascii").strip(), val_json["tree_sha"])


if __name__ == "__main__":
    unittest.main()
