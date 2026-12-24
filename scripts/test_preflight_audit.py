#!/usr/bin/env python3
"""Standard-library unit tests for scripts/preflight_audit.py."""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

import preflight_audit as audit


def write_text(root: Path, relative_path: str, text: str) -> None:
    path = root / Path(*relative_path.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def write_bytes(root: Path, relative_path: str, raw: bytes) -> None:
    path = root / Path(*relative_path.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc


class RepoTestCase(unittest.TestCase):
    def make_repo(self, *, base=True, manifest=True) -> Path:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name) / "repo"
        root.mkdir()
        git(root, "init", "-q")
        git(root, "config", "user.name", "ConWan30")
        git(root, "config", "user.email", "218774523+ConWan30@users.noreply.github.com")
        git(root, "config", "core.autocrlf", "false")
        write_text(root, "README.md", "# clean fixture\n")
        if manifest:
            write_text(root, "Cargo.toml", "[workspace]\n")
        git(root, "add", ".")
        git(root, "commit", "-qm", "initial")
        if base:
            git(root, "update-ref", "refs/remotes/origin/main", "HEAD")
        metadata = {"packages": [{"name": "fixture", "version": "1", "license": "MIT"}]}
        loader = patch.object(audit, "load_cargo_metadata", return_value=metadata)
        self.metadata = loader.start()
        self.addCleanup(loader.stop)
        return root

    def commit_all(self, repo: Path, message: str = "change") -> None:
        git(repo, "add", ".")
        git(repo, "commit", "-qm", message)

    def run_cli(self, *args: str):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            rc = audit.main(list(args))
        return rc, stdout.getvalue(), stderr.getvalue()

    def run_json_cli(self, *args: str):
        rc, stdout, stderr = self.run_cli(*args, "--json")
        self.assertEqual("", stderr)
        return rc, json.loads(stdout)


class TestLicenseEvaluator(unittest.TestCase):
    def test_exact_default_license_policy(self):
        self.assertEqual(audit.ALLOWED_LICENSES, {
            "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
            "Unicode-3.0", "Apache-2.0 WITH LLVM-exception",
        })
        for name in ("ISC", "Zlib", "BSL-1.0", "CC0-1.0"):
            with self.subTest(name=name):
                self.assertFalse(audit.evaluate_license_expression(name, "rusqlite"))
                self.assertFalse(audit.evaluate_license_expression("MIT AND " + name))
                self.assertTrue(audit.evaluate_license_expression("MIT OR " + name))

    def test_spdx_or_and_parentheses(self):
        self.assertTrue(audit.evaluate_license_expression("MIT OR Apache-2.0"))
        self.assertTrue(audit.evaluate_license_expression("(MIT OR Apache-2.0) AND Unicode-3.0"))
        self.assertTrue(audit.evaluate_license_expression("Apache-2.0 WITH LLVM-exception"))
        self.assertTrue(audit.evaluate_license_expression("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"))
        self.assertTrue(audit.evaluate_license_expression("Unicode-3.0"))

    def test_spdx_or_allows_one_approved_disjunct(self):
        self.assertTrue(audit.evaluate_license_expression("MIT OR Apache-2.0 OR LGPL-2.1-or-later"))
        self.assertTrue(audit.evaluate_license_expression("MIT OR Apache-2.0 OR BSD-1-Clause"))
        self.assertTrue(audit.evaluate_license_expression("Unlicense OR MIT"))

    def test_spdx_and_rejects_one_disallowed_conjunct(self):
        self.assertFalse(audit.evaluate_license_expression("MIT AND GPL-3.0"))
        self.assertFalse(audit.evaluate_license_expression("(MIT OR Apache-2.0) AND GPL-3.0"))

    def test_copyleft_unknown_missing_and_malformed_fail_closed(self):
        self.assertFalse(audit.evaluate_license_expression("GPL-3.0"))
        self.assertFalse(audit.evaluate_license_expression("AGPL-3.0"))
        self.assertFalse(audit.evaluate_license_expression("LGPL-2.1-or-later"))
        self.assertFalse(audit.evaluate_license_expression("MPL-2.0"))
        self.assertFalse(audit.evaluate_license_expression("UNLICENSED"))
        self.assertFalse(audit.evaluate_license_expression(None))
        self.assertFalse(audit.evaluate_license_expression(""))
        self.assertFalse(audit.evaluate_license_expression("(MIT OR Apache-2.0"))

    def test_legacy_cargo_slash_form_is_disjunctive(self):
        self.assertTrue(audit.evaluate_license_expression("MIT/Apache-2.0"))

    def test_sqlite_public_domain_exception(self):
        self.assertTrue(audit.evaluate_license_expression("Public Domain", "libsqlite3-sys"))
        self.assertTrue(audit.evaluate_license_expression("LicenseRef-SQLite", "rusqlite"))
        self.assertFalse(audit.evaluate_license_expression("Public Domain", "other-crate"))
        self.assertFalse(audit.evaluate_license_expression("LicenseRef-SQLite", "other-crate"))

    def test_license_metadata_injection_passes(self):
        metadata = {
            "packages": [
                {"name": "good", "version": "1.0.0", "license": "MIT OR Apache-2.0"},
                {"name": "libsqlite3-sys", "version": "0.30.1", "license": "Public Domain"},
            ]
        }
        result = audit.audit_licenses(Path.cwd(), metadata=metadata)
        self.assertEqual("pass", result["status"])
        self.assertEqual([], result["violations"])
        self.assertIn("2 resolved Cargo packages", result["detail"])

    def test_empty_cargo_resolution_is_indeterminate(self):
        with self.assertRaisesRegex(audit.AuditSetupError, "non-empty packages"):
            audit.audit_licenses(Path.cwd(), metadata={"packages": []})

    def test_license_metadata_injection_reports_exact_package(self):
        metadata = {
            "packages": [
                {"name": "bad", "version": "2.0.0", "license": "GPL-3.0"},
                {"name": "missing", "version": "3.0.0", "license": None},
            ]
        }
        result = audit.audit_licenses(Path.cwd(), metadata=metadata)
        self.assertEqual("fail", result["status"])
        self.assertEqual(
            [
                {"package": "bad@2.0.0", "license": "GPL-3.0"},
                {"package": "missing@3.0.0", "license": "None"},
            ],
            [{"package": row["package"], "license": row["license"]} for row in result["violations"]],
        )


class TestLineEndingAndWordingScans(unittest.TestCase):
    def test_phrase_separators_keep_source_coordinates(self):
        cases = [
            ("tamperproof", "tamperproof"),
            ("integrates  \t with", "integrates with"),
            ("detects\u00a0cheating", "detects cheating"),
            ("integrates\u200bwith", "integrates with"),
            ("self\u00adproving", "self-proving"),
            ("fair\u2060proof", "fair-proof"),
            ("VERI\ufeffFIED", "verified"),
            ("p\u200brove", "prove"),
        ]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_text(root, "doc.md", "".join("ok " + raw + "!\n" for raw, _ in cases))
            rows = audit.audit_wording(root, ["doc.md"])["violations"]
        self.assertEqual([(i, 4, raw, term) for i, (raw, term) in enumerate(cases, 1)],
                         [(v["line"], v["column"], v["match"], v["matched_term"]) for v in rows])

    def test_wrapped_phrase_reports_start_only_once(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_text(root, "doc.md", "ok detects \n\n  cheating and prove\n")
            rows = audit.audit_wording(root, ["doc.md"])["violations"]
        self.assertEqual([(1, 4, "detects cheating"), (3, 16, "prove")],
                         [(r["line"], r["column"], r["matched_term"]) for r in rows])

    def test_missing_expected_input_is_an_error(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(audit.AuditSetupError, "missing.txt"):
                audit.audit_lf_bom(Path(temp), ["missing.txt"])

    def test_lf_bom_clean_and_exact_failures(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_text(root, "clean.txt", "one\ntwo\n")
            write_bytes(root, "bad.txt", b"one\r\ntwo\nthree\rfour\n")
            write_bytes(root, "bom.md", b"\xef\xbb\xbfhello\n")
            result = audit.audit_lf_bom(root, ["clean.txt", "bad.txt", "bom.md"])

        self.assertEqual("fail", result["status"])
        rows = [(row["path"], row["line"], row["kind"]) for row in result["violations"]]
        self.assertIn(("bad.txt", 1, "carriage_return"), rows)
        self.assertIn(("bad.txt", 3, "carriage_return"), rows)
        self.assertIn(("bom.md", 1, "utf8_bom"), rows)
        self.assertEqual(3, len(result["violations"]))

    def test_lf_bom_skips_binary_extensions_and_nul_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_bytes(root, "image.png", b"a\rb\n")
            write_bytes(root, "blob.dat", b"abc\0def\r\n")
            result = audit.audit_lf_bom(root, ["image.png", "blob.dat"])
        self.assertEqual("pass", result["status"])
        self.assertEqual([], result["violations"])
        self.assertIn("0 text files scanned", result["detail"])

    def test_lf_bom_streams_past_binary_detection_prefix(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            raw = (b"ok\n" * 3000) + b"late\r\n"
            write_bytes(root, "large.txt", raw)
            result = audit.audit_lf_bom(root, ["large.txt"])
        self.assertEqual("fail", result["status"])
        self.assertEqual(1, len(result["violations"]))
        self.assertEqual(3001, result["violations"][0]["line"])
        self.assertEqual("carriage_return", result["violations"][0]["kind"])

    def test_non_regular_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "directory.txt").mkdir()
            with self.assertRaises(audit.AuditSetupError) as caught:
                audit.audit_lf_bom(root, ["directory.txt"])
        self.assertIn("non-regular file", str(caught.exception))

    def test_wording_detects_every_required_term(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for index, term in enumerate(audit.BANNED_TERMS):
                write_text(root, f"doc{index}.md", f"prefix {term} suffix\n")
            result = audit.audit_wording(root, [f"doc{index}.md" for index in range(len(audit.BANNED_TERMS))])
        self.assertEqual("fail", result["status"])
        self.assertEqual(sorted(audit.BANNED_TERMS), sorted(row["matched_term"] for row in result["violations"]))
        self.assertTrue(all(row["line"] == 1 and row["column"] == 8 for row in result["violations"]))

    def test_wording_boundaries_and_exact_reporting(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_text(
                root,
                "docs.md",
                "proven tampered UNVERIFIED\n"
                "prove and PROVES\n"
                "tamper and tamper-proof\n"
                "vendor integrates with example\n",
            )
            result = audit.audit_wording(root, ["docs.md"])
        self.assertEqual("fail", result["status"])
        rows = [(row["line"], row["matched_term"], row["column"]) for row in result["violations"]]
        self.assertEqual(
            [
                (2, "prove", 1),
                (2, "proves", 11),
                (3, "tamper", 1),
                (3, "tamper-proof", 12),
                (4, "integrates with", 8),
            ],
            rows,
        )

    def test_wording_self_exclusion_is_narrow(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_text(root, "scripts/preflight_audit.py", "prove\n")
            write_text(root, "scripts/test_preflight_audit.py", "verified\n")
            write_text(root, "scripts/other.py", "prove\n")
            result = audit.audit_wording(
                root,
                [
                    "scripts/preflight_audit.py",
                    "scripts/test_preflight_audit.py",
                    "scripts/other.py",
                ],
            )
        self.assertEqual("fail", result["status"])
        self.assertEqual(1, len(result["violations"]))
        self.assertEqual("scripts/other.py", result["violations"][0]["path"])
        self.assertEqual("prove", result["violations"][0]["matched_term"])


class TestV2WordingRules(unittest.TestCase):
    def test_hard_bans_fire_in_every_path(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_text(root, "docs/architecture/claim.md", "we shut out cheat software\n")
            write_text(root, "README.md", "an anti-cheat claim\n")
            result = audit.audit_wording(
                root, ["docs/architecture/claim.md", "README.md"])
        self.assertEqual("fail", result["status"])
        self.assertEqual(
            [("README.md", "anti-cheat"), ("docs/architecture/claim.md", "shut out cheat")],
            sorted((row["path"], row["matched_term"]) for row in result["violations"]),
        )

    def test_technical_terms_allowed_only_in_v2_scopes(self):
        text = "attestation verified prove VERIFIED_ANCHORED_PQ\n"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_text(root, "docs/architecture/spec.md", text)
            write_text(root, "docs/specs/v2/spec.md", text)
            write_text(root, "crates/demo/spec.md", text)
            write_text(root, "doc.md", text)
            result = audit.audit_wording(
                root,
                ["docs/architecture/spec.md", "docs/specs/v2/spec.md",
                 "crates/demo/spec.md", "doc.md"],
            )
        rows = [row for row in result["violations"] if row["path"] == "doc.md"]
        self.assertEqual(3, len(rows))
        self.assertEqual(
            ["doc.md"],
            sorted({row["path"] for row in result["violations"]}),
        )

    def test_verdict_enum_tokens_never_flagged(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_text(
                root, "doc.md",
                "VERIFIED_ANCHORED_PQ VERIFIED_LOCAL_HARDWARE_ONLY "
                "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED\n")
            result = audit.audit_wording(root, ["doc.md"])
        self.assertEqual("pass", result["status"])
        self.assertEqual([], result["violations"])

    def test_v2_static_bans_exact_kinds(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_text(root, "web/index.html", '<a href="check/?k=qorkey:1">x</a>\n')
            write_text(root, "contracts/Anchor.sol", "address a = ecrecover(h, v, r, s);\n")
            write_text(root, "Cargo.lock", 'name = "ark-bn254"\nname = "bls12_381"\n')
            write_text(root, "crates/demo/src/lib.rs", "#[cfg(feature = \"tlsn_insecure\")]\n")
            result = audit.audit_wording(
                root,
                ["web/index.html", "contracts/Anchor.sol", "Cargo.lock",
                 "crates/demo/src/lib.rs"],
            )
        self.assertEqual("fail", result["status"])
        self.assertEqual(
            ["v2_ecrecover", "v2_pairing_curve", "v2_pairing_curve",
             "v2_query_key_pin", "v2_tlsn_insecure_unguarded"],
            sorted(row["kind"] for row in result["violations"]),
        )

    def test_tlsn_insecure_with_compile_error_guard_passes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write_text(
                root, "crates/demo/src/lib.rs",
                '#[cfg(feature = "tlsn_insecure")]\ncompile_error!("no");\n')
            result = audit.audit_wording(root, ["crates/demo/src/lib.rs"])
        self.assertEqual("pass", result["status"])


class TestFrozenSurfacePredicates(unittest.TestCase):
    def test_frozen_surface_paths(self):
        frozen = [
            "contracts/example.json",
            "src/seal.rs",
            "nested/deeper/seal.rs",
            "hand_timeline.v0.jsonl",
            "capture/hand_timeline.v0.jsonl",
            "schema/receipt.v0.json",
            "schemas/receipt.v0.json",
            "qor-receipt/v0/schema.json",
            "spec/qor-receipt/v0/receipt.schema.json",
        ]
        for path in frozen:
            with self.subTest(path=path):
                self.assertTrue(audit.is_frozen_surface_path(path))

    def test_non_frozen_paths(self):
        not_frozen = [
            "contracts.md",
            "src/sealing.rs",
            "docs/hand_timeline.v0.jsonl.md",
            "schema/other.json",
            "qor_receipt/receipt.py",
            "spec/match-receipt-v0.md",
        ]
        for path in not_frozen:
            with self.subTest(path=path):
                self.assertFalse(audit.is_frozen_surface_path(path))

    def test_frozen_violations_exact_paths(self):
        result = audit.frozen_violations_for_files(["contracts/a.json", "safe/file.py", "x/seal.rs"])
        self.assertEqual(["contracts/a.json", "x/seal.rs"], [row["path"] for row in result])


class TestCli(RepoTestCase):
    def assert_dirty(self, repo, path):
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(2, rc)
        self.assertFalse(report["ok"])
        self.assertEqual(5, report["summary"]["error"])
        self.assertIn("dirty", report["checks"]["lf_bom"]["error"])
        self.assertIn(path, report["checks"]["frozen_surfaces"]["error"])
        self.metadata.assert_not_called()

    def test_clean_local_rewrite_cannot_mask_committed_violation(self):
        repo = self.make_repo()
        write_text(repo, "doc.md", "prove\n")
        self.commit_all(repo)
        write_text(repo, "doc.md", "ok\n")
        self.assert_dirty(repo, "doc.md")

    def test_missing_on_disk_is_not_a_committed_deletion(self):
        repo = self.make_repo()
        write_text(repo, "doc.md", "prove\n")
        self.commit_all(repo)
        (repo / "doc.md").rename(repo.parent / "aside.md")
        self.assert_dirty(repo, "doc.md")

    def test_commit_bytes_scanned_even_when_git_ignores_worktree_edit(self):
        repo = self.make_repo()
        write_bytes(repo, "doc.md", b"prove\r\n")
        self.commit_all(repo)
        git(repo, "update-index", "--assume-unchanged", "doc.md")
        write_text(repo, "doc.md", "ok\n")
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(1, rc)
        for name, kind in [("lf_bom", "carriage_return"), ("wording", "banned_wording")]:
            row, = report["checks"][name]["violations"]
            self.assertEqual(("doc.md", 1, kind), (row["path"], row["line"], row["kind"]))

    def test_committed_deletion_skips_only_the_removed_content(self):
        repo = self.make_repo()
        (repo / "README.md").rename(repo.parent / "aside.md")
        self.commit_all(repo)
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(0, rc)
        self.assertIn("0 text files scanned", report["checks"]["lf_bom"]["detail"])
        self.assertIn("1 changed file inspected", report["checks"]["frozen_surfaces"]["detail"])

    def test_unreadable_git_object_never_falls_back_to_local_bytes(self):
        repo = self.make_repo()
        with patch.object(audit, "git_changes", return_value={"README.md": "1" * 40}):
            rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(2, rc)
        for key in ("wording", "lf_bom"):
            self.assertIn("cannot read committed blob", report["checks"][key]["error"])

    def test_git_replacement_cannot_hide_original_commit(self):
        repo = self.make_repo()
        write_text(repo, "doc.md", "prove\n")
        self.commit_all(repo)
        git(repo, "replace", "HEAD", "HEAD~1")
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(1, rc)
        row, = report["checks"]["wording"]["violations"]
        self.assertEqual(("doc.md", "prove"), (row["path"], row["matched_term"]))

    def test_malformed_diff_or_non_regular_blob_is_setup_error(self):
        oid = "a" * 40
        for record, reason in (
            ("incomplete", "incomplete Git diff"),
            ("unexpected\0x\0", "invalid Git change record"),
            (f":000000 120000 {oid} {oid} A\0link\0", "non-regular file"),
            (f":000000 100644 {oid} invalid A\0x\0", "invalid Git blob ID"),
        ):
            with self.subTest(record=record), patch.object(audit, "run_git", side_effect=[oid, record]):
                with self.assertRaisesRegex(audit.AuditSetupError, reason):
                    audit.git_changes(Path.cwd(), "HEAD~1")

    def test_staged_edit_stops_before_audit(self):
        repo = self.make_repo()
        write_text(repo, "README.md", "prove\n")
        git(repo, "add", "README.md")
        self.assert_dirty(repo, "README.md")

    def test_unstaged_frozen_edit_stops_before_audit(self):
        repo = self.make_repo()
        write_text(repo, "contracts/data.json", "{}\n")
        self.commit_all(repo)
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        write_text(repo, "contracts/data.json", "[]\n")
        self.assert_dirty(repo, "contracts/data.json")

    def test_untracked_nested_path_cannot_escape_auto_scope(self):
        repo = self.make_repo()
        git(repo, "config", "status.showUntrackedFiles", "no")
        write_text(repo, "contracts/new.json", "{}\n")
        self.assert_dirty(repo, "contracts/new.json")

    def test_rename_preserves_both_frozen_paths_and_scans_destination(self):
        repo = self.make_repo()
        write_text(repo, "contracts/a.json", "{}\n")
        write_text(repo, "src/seal.rs", "prove\n")
        write_text(repo, "ordinary.txt", "ok\n")
        self.commit_all(repo)
        git(repo, "config", "diff.renames", "true")
        git(repo, "mv", "contracts/a.json", "a.json")
        git(repo, "mv", "src/seal.rs", "moved file.rs")
        git(repo, "mv", "ordinary.txt", "contracts/added.txt")
        self.commit_all(repo)
        rc, report = self.run_json_cli("--repo-root", str(repo), "--base", "HEAD~1")
        self.assertEqual(1, rc)
        frozen = report["checks"]["frozen_surfaces"]
        self.assertEqual(["contracts/a.json", "contracts/added.txt", "src/seal.rs"],
                         [v["path"] for v in frozen["violations"]])
        word, = report["checks"]["wording"]["violations"]
        self.assertEqual(("moved file.rs", 1, "prove"), (word["path"], word["line"], word["matched_term"]))

    def test_option_like_base_never_writes_a_diff(self):
        repo = self.make_repo()
        output = repo.parent / "unexpected"
        rc, report = self.run_json_cli("--repo-root", str(repo), f"--base=--output={output}")
        self.assertFalse(output.exists())
        self.assertEqual(2, rc)
        self.assertIn("invalid --base", report["checks"]["frozen_surfaces"]["error"])
        self.metadata.assert_not_called()

    def test_missing_auto_base_is_setup_error(self):
        repo = self.make_repo(base=False)
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(2, rc)
        self.assertIn("origin/main", report["checks"]["frozen_surfaces"]["error"])
        self.assertFalse(report["ok"])

    def test_missing_manifest_is_setup_error(self):
        repo = self.make_repo(manifest=False)
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(2, rc)
        self.assertIn("Cargo.toml", report["checks"]["licenses"]["error"])
        self.assertFalse(report["ok"])

    def test_unacknowledged_skips_cannot_pass(self):
        for name in audit.CHECK_NAMES:
            checks = {key: audit.make_check(key, "pass", "ok") for key in audit.CHECK_NAMES}
            for status in ("skipped", "unknown"):
                checks[name] = audit.make_check(name, status, "unavailable")
                self.assertEqual(2, audit.compute_exit_code(checks))
            checks.pop(name)
            self.assertEqual(2, audit.compute_exit_code(checks))

    def test_nul_in_text_is_reported_even_after_the_first_block(self):
        repo = self.make_repo()
        write_bytes(repo, "a.txt", b"ok\0\n")
        write_bytes(repo, "b.txt", b"line\n" * 2000 + b"\0end")
        self.commit_all(repo)
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(2, rc)
        for name in ("lf_bom", "wording"):
            check = report["checks"][name]
            self.assertEqual("error", check["status"])
            self.assertEqual([{"path": path, "reason": "nul_byte"} for path in ("a.txt", "b.txt")],
                             check["skipped_files"])

    def test_clean_repo_passes_and_json_schema(self):
        repo = self.make_repo()
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(0, rc)
        self.assertEqual(audit.SCHEMA_VERSION, report["schema_version"])
        self.assertTrue(report["ok"])
        self.assertEqual(0, report["exit_code"])
        self.assertEqual("diff:origin/main", report["scan_scope"])
        self.assertEqual({"lf_bom", "wording", "frozen_surfaces", "licenses", "checker_digest"}, set(report["checks"]))
        self.assertEqual("pass", report["checks"]["lf_bom"]["status"])
        self.assertEqual("pass", report["checks"]["wording"]["status"])
        self.assertEqual("pass", report["checks"]["frozen_surfaces"]["status"])
        self.assertEqual("pass", report["checks"]["licenses"]["status"])
        self.assertEqual({"pass": 4, "fail": 0, "skipped": 1, "error": 0, "violations": 0}, report["summary"])
        self.assertEqual("skipped", report["checks"]["checker_digest"]["status"])

    def test_cli_crlf_and_bom_fail_with_exact_locations(self):
        repo = self.make_repo()
        write_bytes(repo, "bad.txt", b"ok\r\nsecond\n")
        write_bytes(repo, "bom.md", b"\xef\xbb\xbftext\n")
        self.commit_all(repo)
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(1, rc)
        rows = [(row["path"], row["line"], row["kind"]) for row in report["checks"]["lf_bom"]["violations"]]
        self.assertIn(("bad.txt", 1, "carriage_return"), rows)
        self.assertIn(("bom.md", 1, "utf8_bom"), rows)

    def test_cli_wording_fail_with_exact_location(self):
        repo = self.make_repo()
        write_text(repo, "docs.md", "clean\nthis line can prove too much\n")
        self.commit_all(repo)
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(1, rc)
        rows = report["checks"]["wording"]["violations"]
        self.assertEqual(1, len(rows))
        self.assertEqual("docs.md", rows[0]["path"])
        self.assertEqual(2, rows[0]["line"])
        self.assertEqual(15, rows[0]["column"])
        self.assertEqual("prove", rows[0]["matched_term"])

    def test_base_scopes_content_scans_to_changed_files(self):
        repo = self.make_repo()
        write_bytes(repo, "old.txt", b"already\r\ncommitted\n")
        self.commit_all(repo, "base with legacy violation")
        write_text(repo, "new.txt", "clean addition\n")
        self.commit_all(repo, "clean change")
        rc, report = self.run_json_cli("--repo-root", str(repo), "--base", "HEAD~1")
        self.assertEqual(0, rc)
        self.assertEqual("diff:HEAD~1", report["scan_scope"])
        self.assertIn("1 text files scanned", report["checks"]["lf_bom"]["detail"])

    def test_origin_main_is_auto_detected(self):
        repo = self.make_repo()
        base_sha = git(repo, "rev-parse", "HEAD").stdout.strip()
        write_bytes(repo, "bad.txt", b"bad\r\n")
        self.commit_all(repo, "bad change")
        git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(1, rc)
        self.assertEqual("origin/main", report["base"])
        self.assertEqual("auto", report["base_source"])
        self.assertEqual("diff:origin/main", report["scan_scope"])

    def test_frozen_surface_diff_is_rejected_exactly(self):
        repo = self.make_repo()
        write_text(repo, "contracts/frozen.json", "{}\n")
        self.commit_all(repo, "touch frozen surface")
        rc, report = self.run_json_cli("--repo-root", str(repo), "--base", "HEAD~1")
        self.assertEqual(1, rc)
        rows = report["checks"]["frozen_surfaces"]["violations"]
        self.assertEqual(1, len(rows))
        self.assertEqual("contracts/frozen.json", rows[0]["path"])
        self.assertEqual("frozen_surface", rows[0]["kind"])

    def test_allow_frozen_acknowledges_diff(self):
        repo = self.make_repo()
        write_text(repo, "contracts/frozen.json", "{}\n")
        self.commit_all(repo, "touch frozen surface")
        rc, report = self.run_json_cli("--repo-root", str(repo), "--base", "HEAD~1", "--allow-frozen")
        self.assertEqual(0, rc)
        self.assertEqual("skipped", report["checks"]["frozen_surfaces"]["status"])
        self.assertIs(True, report["checks"]["frozen_surfaces"]["acknowledged"])
        self.assertIn("preflight-audit: WAIVER (exit 0)", audit.render_text(report))

    def test_bad_base_is_setup_error_exit_2(self):
        repo = self.make_repo()
        rc, report = self.run_json_cli("--repo-root", str(repo), "--base", "missing-ref")
        self.assertEqual(2, rc)
        self.assertEqual("error", report["checks"]["lf_bom"]["status"])
        self.assertEqual("error", report["checks"]["frozen_surfaces"]["status"])
        self.assertGreaterEqual(report["summary"]["error"], 2)

    def test_non_git_repo_is_setup_error_exit_2(self):
        with tempfile.TemporaryDirectory() as temp:
            rc, report = self.run_json_cli("--repo-root", temp)
        self.assertEqual(2, rc)
        self.assertEqual(5, report["summary"]["error"])

    def test_subdirectory_repo_root_is_setup_error_exit_2(self):
        repo = self.make_repo()
        subdir = repo / "scripts"
        subdir.mkdir()
        rc, report = self.run_json_cli("--repo-root", str(subdir))
        self.assertEqual(2, rc)
        self.assertEqual(5, report["summary"]["error"])
        self.assertIn("top-level", report["checks"]["lf_bom"]["error"])

    def test_plain_text_output_contains_summary_and_exit_code(self):
        repo = self.make_repo()
        rc, stdout, stderr = self.run_cli("--repo-root", str(repo))
        self.assertEqual(0, rc)
        self.assertEqual("", stderr)
        self.assertIn("preflight-audit: WAIVER (exit 0)", stdout)
        self.assertIn("lf_bom: PASS", stdout)
        self.assertIn("checker_digest: SKIPPED", stdout)
        self.assertIn("summary: 4 pass, 0 fail, 1 skipped, 0 error, 0 violations", stdout)


CHECKER_BYTES = b"// synthetic checker fixture\nsecond line stays raw\n"
WASM_PIN = "a" * 64


def checker_digest_of(raw: bytes) -> str:
    import hashlib
    return hashlib.sha256(raw).hexdigest()


def write_app_fixture(root: Path, *, checker: bytes | None = CHECKER_BYTES,
                      report_sha: str | None = None, readme_sha: str | None = None,
                      report_text: str | None = None, readme_text: str | None = None) -> str:
    digest = checker_digest_of(checker if checker is not None else CHECKER_BYTES)
    if checker is not None:
        write_bytes(root, "web/check/check-core.js", checker)
    if report_text is None:
        report_text = ('const release = Object.freeze({ wasmSha256: "%s", coreSha256: "%s" });\n'
                       % (WASM_PIN, digest if report_sha is None else report_sha))
    write_text(root, "web/app/shared/report.js", report_text)
    if readme_text is None:
        readme_text = "# trial\n\n- JS SHA-256 - `%s`\n" % (digest if readme_sha is None else readme_sha)
    write_text(root, "web/app/trial/README.md", readme_text)
    return digest


class TestCheckerDigest(RepoTestCase):
    def digest_check(self, repo: Path, *extra: str):
        rc, report = self.run_json_cli("--repo-root", str(repo), *extra)
        return rc, report["checks"]["checker_digest"], report

    def test_good_pins_pass(self):
        repo = self.make_repo(base=False)
        write_app_fixture(repo)
        self.commit_all(repo, "app with good pins")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        rc, check, report = self.digest_check(repo)
        self.assertEqual(0, rc)
        self.assertEqual("pass", check["status"])
        self.assertEqual([], check["violations"])
        self.assertEqual({"pass": 5, "fail": 0, "skipped": 0, "error": 0, "violations": 0}, report["summary"])

    def test_stale_pair_fails_on_both_pins(self):
        repo = self.make_repo(base=False)
        write_app_fixture(repo)
        self.commit_all(repo, "good pins")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        write_bytes(repo, "web/check/check-core.js", CHECKER_BYTES + b"// changed checker\n")
        self.commit_all(repo, "checker changed, pins stale")
        rc, check, _ = self.digest_check(repo)
        self.assertEqual(1, rc)
        self.assertEqual("fail", check["status"])
        rows = {(row["path"], row["kind"]) for row in check["violations"]}
        self.assertEqual({("web/app/shared/report.js", "digest_mismatch"),
                          ("web/app/trial/README.md", "digest_mismatch")}, rows)

    def test_readme_only_stale(self):
        repo = self.make_repo(base=False)
        write_app_fixture(repo, readme_sha="b" * 64)
        self.commit_all(repo, "readme stale")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        rc, check, _ = self.digest_check(repo)
        self.assertEqual(1, rc)
        rows = [(row["path"], row["kind"]) for row in check["violations"]]
        self.assertEqual([("web/app/trial/README.md", "digest_mismatch")], rows)

    def test_report_only_stale(self):
        repo = self.make_repo(base=False)
        write_app_fixture(repo, report_sha="c" * 64)
        self.commit_all(repo, "report stale")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        rc, check, _ = self.digest_check(repo)
        self.assertEqual(1, rc)
        rows = [(row["path"], row["kind"]) for row in check["violations"]]
        self.assertEqual([("web/app/shared/report.js", "digest_mismatch")], rows)

    def test_malformed_declarations(self):
        repo = self.make_repo(base=False)
        write_app_fixture(repo, report_text='const release = { coreSha256: "XYZ" };\n',
                          readme_text="# trial\n\n- JS SHA-256 - `ABCD`\n")
        self.commit_all(repo, "malformed pins")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        rc, check, _ = self.digest_check(repo)
        self.assertEqual(1, rc)
        rows = {(row["path"], row["kind"]) for row in check["violations"]}
        self.assertEqual({("web/app/shared/report.js", "malformed_declaration"),
                          ("web/app/trial/README.md", "malformed_declaration")}, rows)

    def test_missing_declaration(self):
        repo = self.make_repo(base=False)
        write_app_fixture(repo, report_text="const release = { wasmSha256: \"x\" };\n")
        self.commit_all(repo, "missing core pin")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        rc, check, _ = self.digest_check(repo)
        self.assertEqual(1, rc)
        rows = [(row["path"], row["kind"]) for row in check["violations"]]
        self.assertEqual([("web/app/shared/report.js", "missing_declaration")], rows)

    def test_duplicate_declaration(self):
        repo = self.make_repo(base=False)
        digest = checker_digest_of(CHECKER_BYTES)
        write_app_fixture(repo, report_text=(
            'const a = { coreSha256: "%s" };\nconst b = { coreSha256: "%s" };\n' % (digest, digest)))
        self.commit_all(repo, "duplicate core pin")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        rc, check, _ = self.digest_check(repo)
        self.assertEqual(1, rc)
        rows = [(row["path"], row["kind"]) for row in check["violations"]]
        self.assertEqual([("web/app/shared/report.js", "duplicate_declaration")], rows)

    def test_missing_checker_with_app_present(self):
        repo = self.make_repo(base=False)
        write_app_fixture(repo, checker=None)
        self.commit_all(repo, "app without checker")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        rc, check, _ = self.digest_check(repo)
        self.assertEqual(1, rc)
        rows = [(row["path"], row["kind"]) for row in check["violations"]]
        self.assertEqual([("web/check/check-core.js", "missing_checker")], rows)

    def test_partial_app_missing_readme(self):
        repo = self.make_repo(base=False)
        write_bytes(repo, "web/check/check-core.js", CHECKER_BYTES)
        digest = checker_digest_of(CHECKER_BYTES)
        write_text(repo, "web/app/shared/report.js",
                   'const release = { coreSha256: "%s" };\n' % digest)
        self.commit_all(repo, "partial app")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        rc, check, _ = self.digest_check(repo)
        self.assertEqual(1, rc)
        rows = [(row["path"], row["kind"]) for row in check["violations"]]
        self.assertEqual([("web/app/trial/README.md", "missing_declaration_file")], rows)

    def test_app_free_export_is_skipped(self):
        repo = self.make_repo()
        rc, check, report = self.digest_check(repo)
        self.assertEqual(0, rc)
        self.assertEqual("skipped", check["status"])
        self.assertIs(True, check["acknowledged"])
        self.assertIn("app-free", check["detail"])

    def test_app_removed_from_app_bearing_base_fails(self):
        repo = self.make_repo(base=False)
        write_app_fixture(repo)
        self.commit_all(repo, "app bearing base")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        for rel in ("web/app/shared/report.js", "web/app/trial/README.md"):
            (repo / Path(*rel.split("/"))).unlink()
        self.commit_all(repo, "remove app")
        rc, check, _ = self.digest_check(repo)
        self.assertEqual(1, rc)
        rows = [(row["path"], row["kind"]) for row in check["violations"]]
        self.assertEqual([("web/app", "app_removed")], rows)

    def test_working_tree_bytes_never_used(self):
        repo = self.make_repo(base=False)
        digest = write_app_fixture(repo)
        self.commit_all(repo, "good pins")
        git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
        # A dirty working tree is a setup error, never a source of bytes.
        write_bytes(repo, "web/check/check-core.js", b"dirty local bytes\n")
        rc, report = self.run_json_cli("--repo-root", str(repo))
        self.assertEqual(2, rc)
        self.assertEqual("error", report["checks"]["checker_digest"]["status"])




class TestT0295GuaranteeStemsAndPrimitives(unittest.TestCase):
    def wording(self, files):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for rel, text in files.items():
                write_text(root, rel, text)
            return audit.audit_wording(root, list(files))

    def test_guarantee_stems_are_hard_bans_with_exact_terms(self):
        result = self.wording({
            "doc.md": "a guarantee here\n",
            "web/page.html": "<p>Offline guarantees</p>\n",
            "docs/architecture/spec.md": "kernel guaranteeing identical bytes\n",
            "README.md": "fully Guaranteed result\n",
        })
        self.assertEqual("fail", result["status"])
        self.assertEqual(
            [
                ("README.md", "guaranteed", "guaranteed"),
                ("doc.md", "guarantee", "guarantee"),
                ("docs/architecture/spec.md", "guaranteeing", "guaranteeing"),
                ("web/page.html", "guarantees", "guarantees"),
            ],
            sorted(
                (row["path"], row["matched_term"], row["match"].lower())
                for row in result["violations"]
            ),
        )
        self.assertTrue(all(row["kind"] == "banned_wording" for row in result["violations"]))

    def test_guarantee_stem_boundaries_and_coordinates(self):
        result = self.wording({
            "doc.md": "guarantees\nx guarantees y\nunguaranteed guaranteedly\n",
        })
        rows = [(row["line"], row["column"], row["matched_term"]) for row in result["violations"]]
        # `unguaranteed`/`guaranteedly` are not standalone stem words.
        self.assertEqual([(1, 1, "guarantees"), (2, 3, "guarantees")], rows)

    def test_primitives_flagged_in_code_outside_legacy_paths(self):
        result = self.wording({
            "crates/demo/src/lib.rs": "let c = \"bn254\"; // BLS12-381\n",
            "crates/demo/src/sig.rs": "ecrecover(h, v, r, s);\n",
            "crates/demo/web.js": "fetch('/check/?k=abc');\n",
            "Cargo.toml": "curve = \"bls12_381\"\n",
        })
        self.assertEqual("fail", result["status"])
        self.assertEqual(
            [
                ("Cargo.toml", "v2_pairing_curve", 10),
                ("crates/demo/src/lib.rs", "v2_pairing_curve", 10),
                ("crates/demo/src/lib.rs", "v2_pairing_curve", 21),
                ("crates/demo/src/sig.rs", "v2_ecrecover", 1),
                ("crates/demo/web.js", "v2_query_key_pin", 15),
            ],
            sorted(
                (row["path"], row["kind"], row["column"]) for row in result["violations"]
            ),
        )

    def test_primitive_mentions_in_prose_and_negative_vectors_pass(self):
        result = self.wording({
            "AGENTS.md": "Never introduce BN254/BLS12-381, ecrecover, or ?k= pins.\n",
            "docs/specs/v2/QOR_JCS_V2.md": "`?k=` query pins are forbidden.\n",
            "docs/specs/v2/vectors/stark.json": '{"proof_system": "groth16-bn254"}\n',
            "notes.txt": "ecrecover\n",
        })
        self.assertEqual("pass", result["status"])
        self.assertEqual([], result["violations"])

    def test_legacy_scoped_primitive_bans_still_fire_in_prose(self):
        result = self.wording({
            "web/readme.md": "pin via ?k=abc\n",
            "contracts/README.md": "uses ecrecover\n",
        })
        self.assertEqual("fail", result["status"])
        self.assertEqual(
            [("contracts/README.md", "v2_ecrecover"), ("web/readme.md", "v2_query_key_pin")],
            sorted((row["path"], row["kind"]) for row in result["violations"]),
        )

    def test_unguarded_tlsn_insecure_still_flagged_exactly(self):
        result = self.wording({"crates/x/src/lib.rs": "#[cfg(tlsn_insecure)]\nfn f() {}\n"})
        self.assertEqual(
            ["v2_tlsn_insecure_unguarded"],
            [row["kind"] for row in result["violations"]],
        )


if __name__ == "__main__":
    unittest.main()
