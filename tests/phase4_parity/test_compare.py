#!/usr/bin/env python3
"""Negative controls + synthetic parity for the T-0290 comparator.

Run: python3 -m unittest discover -s tests/phase4_parity -v
Synthetic result files are built from the manifest expected verdicts;
they exercise comparator behavior only and are never target evidence.
"""
import copy
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "phase4_parity"))
import compare as cmp  # noqa: E402

MANIFEST = json.loads((ROOT / "tests/phase4_parity/corpus_manifest.json")
                      .read_text(encoding="utf-8"))
BACKENDS = ["rust-x86_64", "rust-aarch64", "wasm32", "pyo3",
            "python", "c99", "rv64im"]


def synth(backend, mutate=None):
    rows = []
    for c in MANIFEST["cases"]:
        rows.append({
            "case_id": c["case_id"],
            "input_sha256": c["input_sha256"],
            "verdict": c["expected_verdict"],
            "output_sha256": cmp.output_digest(
                c["case_id"], c["expected_verdict"], c["input_sha256"]),
            "status": "ok",
        })
    if mutate:
        rows = mutate(rows)
    header = {"type": "header", "backend": backend,
              "toolchain": "synthetic", "execution": "synthetic",
              "corpus_sha256": MANIFEST["corpus_sha256"]}
    return header, rows


class CompareTest(unittest.TestCase):
    def run_compare(self, specs, required=BACKENDS):
        with tempfile.TemporaryDirectory() as td:
            paths = []
            for backend, mutate in specs:
                header, rows = synth(backend, mutate)
                p = pathlib.Path(td) / f"{backend}.jsonl"
                p.write_text("\n".join(
                    [json.dumps(header)] +
                    [json.dumps(r) for r in rows]) + "\n")
                paths.append(str(p))
            return cmp.compare(MANIFEST, required, paths)

    def all_backends(self, mutate_one=None):
        return [(b, mutate_one if b == "wasm32" else None)
                for b in BACKENDS]

    def test_corpus_at_least_150_cases(self):
        self.assertGreaterEqual(MANIFEST["case_count"], 150)
        self.assertEqual(MANIFEST["case_count"], len(MANIFEST["cases"]))

    def test_synthetic_full_parity_passes(self):
        ok, problems, _ = self.run_compare(self.all_backends())
        self.assertTrue(ok, problems)

    def test_changed_expected_digest_fails(self):
        def mutate(rows):
            rows[0] = dict(rows[0], output_sha256="0" * 64)
            return rows
        ok, problems, _ = self.run_compare(self.all_backends(mutate))
        self.assertFalse(ok)
        self.assertTrue(any("output digest" in p for p in problems))

    def test_changed_input_digest_fails(self):
        def mutate(rows):
            rows[0] = dict(rows[0], input_sha256="0" * 64)
            return rows
        ok, problems, _ = self.run_compare(self.all_backends(mutate))
        self.assertFalse(ok)
        self.assertTrue(any("input digest" in p for p in problems))

    def test_absent_target_fails(self):
        specs = [(b, None) for b in BACKENDS if b != "rv64im"]
        ok, problems, _ = self.run_compare(specs)
        self.assertFalse(ok)
        self.assertTrue(any("absent required backend: rv64im" in p
                            for p in problems))

    def test_missing_case_fails(self):
        ok, problems, _ = self.run_compare(
            self.all_backends(lambda rows: rows[1:]))
        self.assertFalse(ok)
        self.assertTrue(any("missing case" in p for p in problems))

    def test_duplicate_case_fails(self):
        ok, problems, _ = self.run_compare(
            self.all_backends(lambda rows: rows + [rows[0]]))
        self.assertFalse(ok)
        self.assertTrue(any("duplicate case" in p for p in problems))

    def test_skipped_fails(self):
        def mutate(rows):
            rows[0] = dict(rows[0], status="skipped", reason="n/a")
            return rows
        ok, problems, _ = self.run_compare(self.all_backends(mutate))
        self.assertFalse(ok)
        self.assertTrue(any("skipped" in p for p in problems))

    def test_unsupported_fails(self):
        def mutate(rows):
            rows[0] = dict(rows[0], status="unsupported",
                           verdict="UNSUPPORTED", reason="no surface")
            return rows
        ok, problems, _ = self.run_compare(self.all_backends(mutate))
        self.assertFalse(ok)
        self.assertTrue(any("unsupported" in p for p in problems))

    def test_divergent_verdict_fails(self):
        def mutate(rows):
            c = MANIFEST["cases"][0]
            rows[0] = dict(rows[0], verdict="PASS",
                           output_sha256=cmp.output_digest(
                               c["case_id"], "PASS", c["input_sha256"]))
            return rows
        ok, problems, _ = self.run_compare(self.all_backends(mutate))
        self.assertFalse(ok)
        cid = MANIFEST["cases"][0]["case_id"]
        self.assertTrue(any(p.startswith(f"divergent verdicts for {cid}:")
                            for p in problems), problems)

    def test_python_adapter_rows_match_expected_where_executed(self):
        sys.path.insert(0, str(ROOT / "scripts" / "phase4_parity"))
        import python_adapter
        _, rows = python_adapter.run(ROOT)
        expected = {c["case_id"]: c["expected_verdict"]
                    for c in MANIFEST["cases"]}
        executed = [r for r in rows if r["status"] == "ok"]
        self.assertGreater(len(executed), 0)
        for r in executed:
            self.assertEqual(r["verdict"], expected[r["case_id"]],
                             r["case_id"])

def synth_lines(backend, header_over=None, row_mutate=None):
    header, rows = synth(backend)
    if header_over:
        header = dict(header, **header_over)
    if row_mutate:
        rows = row_mutate(rows)
    return [json.dumps(header)] + [json.dumps(r) for r in rows]


class HardenedCompareTest(unittest.TestCase):
    """Round 2 (B4) fail-closed regression controls."""

    def run_files(self, files, required=BACKENDS, manifest=None):
        """files: {backend_filename: list of raw JSONL lines}."""
        manifest = MANIFEST if manifest is None else manifest
        with tempfile.TemporaryDirectory() as td:
            paths = []
            for name, lines in files.items():
                p = pathlib.Path(td) / f"{name}.jsonl"
                p.write_text("\n".join(lines) + "\n", encoding="utf-8")
                paths.append(str(p))
            return cmp.compare(manifest, required, paths)

    def all_files(self, override=None):
        files = {b: synth_lines(b) for b in BACKENDS}
        if override:
            files.update(override)
        return files

    def assert_problem(self, result, needle):
        ok, problems, _ = result
        self.assertFalse(ok, problems)
        self.assertTrue(any(needle in p for p in problems),
                        f"{needle!r} not in {problems}")

    def run_cli(self, manifest_obj, require, files):
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            mp = pathlib.Path(td) / "manifest.json"
            mp.write_text(json.dumps(manifest_obj), encoding="utf-8")
            paths = []
            for name, lines in files.items():
                p = pathlib.Path(td) / f"{name}.jsonl"
                p.write_text("\n".join(lines) + "\n", encoding="utf-8")
                paths.append(str(p))
            argv = [sys.executable,
                    str(ROOT / "scripts/phase4_parity/compare.py"),
                    "--manifest", str(mp)]
            if require is not None:
                argv += ["--require", require]
            proc = subprocess.run(argv + paths, capture_output=True,
                                  text=True, check=False)
            return proc.returncode, proc.stdout

    # --- manifest validation ---
    def test_baseline_all_files_pass(self):
        ok, problems, _ = self.run_files(self.all_files())
        self.assertTrue(ok, problems)

    def test_manifest_under_150_cases_fails(self):
        m = copy.deepcopy(MANIFEST)
        m["cases"] = m["cases"][:149]
        m["case_count"] = 149
        m["corpus_sha256"] = cmp.corpus_digest(m["cases"])
        self.assert_problem(self.run_files(self.all_files(), manifest=m),
                            "manifest: 149 cases < 150 required")

    def test_manifest_case_count_mismatch_fails(self):
        m = copy.deepcopy(MANIFEST)
        m["case_count"] = len(m["cases"]) + 1
        self.assert_problem(
            self.run_files(self.all_files(), manifest=m),
            f"manifest: case_count {len(m['cases']) + 1} != "
            f"len(cases) {len(m['cases'])}")

    def test_manifest_bool_case_count_fails(self):
        m = copy.deepcopy(MANIFEST)
        m["case_count"] = True
        self.assert_problem(self.run_files(self.all_files(), manifest=m),
                            "manifest: case_count not an integer (True)")

    def test_manifest_duplicate_case_id_fails(self):
        m = copy.deepcopy(MANIFEST)
        m["cases"][1] = dict(m["cases"][1], case_id=m["cases"][0]["case_id"])
        m["corpus_sha256"] = cmp.corpus_digest(m["cases"])
        self.assert_problem(
            self.run_files(self.all_files(), manifest=m),
            f"manifest: duplicate case_id {m['cases'][0]['case_id']}")

    def test_manifest_bad_corpus_sha256_fails(self):
        m = copy.deepcopy(MANIFEST)
        m["corpus_sha256"] = "0" * 64
        self.assert_problem(
            self.run_files(self.all_files(), manifest=m),
            "manifest: corpus_sha256 does not match cases")

    def test_manifest_not_object_fails(self):
        self.assert_problem(
            self.run_files(self.all_files(), manifest=[]),
            "manifest: not a JSON object")

    def test_corpus_digest_matches_committed_manifest(self):
        self.assertEqual(cmp.corpus_digest(MANIFEST["cases"]),
                         MANIFEST["corpus_sha256"])

    # --- required backends ---
    def test_empty_require_fails_closed(self):
        self.assert_problem(self.run_files(self.all_files(), required=[]),
                            "no required backends given (--require empty)")

    def test_cli_empty_require_exits_1(self):
        rc, out = self.run_cli(MANIFEST, "", self.all_files())
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL no required backends given (--require empty)",
                      out)
        self.assertIn("PARITY FAIL", out)

    def test_cli_missing_require_exits_1(self):
        rc, out = self.run_cli(MANIFEST, None, self.all_files())
        self.assertEqual(rc, 1, out)
        self.assertIn("PARITY FAIL", out)

    def test_cli_full_require_synthetic_exits_0(self):
        rc, out = self.run_cli(MANIFEST, ",".join(BACKENDS),
                               self.all_files())
        self.assertEqual(rc, 0, out)
        self.assertIn("PARITY PASS", out)

    # --- strict JSONL typing ---
    def test_non_dict_jsonl_lines_fail_without_crash(self):
        for bad in ("[]", '"str"', "123", "null"):
            with self.subTest(line=bad):
                lines = synth_lines("wasm32") + [bad]
                self.assert_problem(
                    self.run_files(self.all_files({"wasm32": lines})),
                    "is not a JSON object")

    def test_non_dict_header_fails_without_crash(self):
        lines = ["[]"] + synth_lines("wasm32")[1:]
        self.assert_problem(
            self.run_files(self.all_files({"wasm32": lines})),
            "header line is not a JSON object")

    def test_invalid_json_line_fails_without_crash(self):
        lines = synth_lines("wasm32") + ["{not json"]
        self.assert_problem(
            self.run_files(self.all_files({"wasm32": lines})),
            "invalid JSON")

    def test_null_or_unhashable_case_id_fails_without_crash(self):
        for bad in (None, [], {}, 7, ""):
            with self.subTest(case_id=bad):
                def mutate(rows, bad=bad):
                    rows[0] = dict(rows[0], case_id=bad)
                    return rows
                self.assert_problem(
                    self.run_files(self.all_files(
                        {"wasm32": synth_lines("wasm32",
                                               row_mutate=mutate)})),
                    "wasm32: line 2 case_id not a non-empty string")

    def test_null_or_unhashable_verdict_fails_without_crash(self):
        for bad in (None, [], {}, 7):
            with self.subTest(verdict=bad):
                def mutate(rows, bad=bad):
                    rows[0] = dict(rows[0], verdict=bad)
                    return rows
                cid = MANIFEST["cases"][0]["case_id"]
                self.assert_problem(
                    self.run_files(self.all_files(
                        {"wasm32": synth_lines("wasm32",
                                               row_mutate=mutate)})),
                    f"wasm32: {cid} verdict missing or not a string")

    def test_null_status_or_digest_fails_without_crash(self):
        cid = MANIFEST["cases"][0]["case_id"]
        for field in ("status", "input_sha256", "output_sha256"):
            with self.subTest(field=field):
                def mutate(rows, field=field):
                    rows[0] = dict(rows[0], **{field: None})
                    return rows
                self.assert_problem(
                    self.run_files(self.all_files(
                        {"wasm32": synth_lines("wasm32",
                                               row_mutate=mutate)})),
                    f"wasm32: {cid} {field} missing or not a string")

    def test_non_string_backend_fails_without_crash(self):
        self.assert_problem(
            self.run_files(self.all_files(
                {"wasm32": synth_lines("wasm32",
                                       header_over={"backend": ["x"]})})),
            "header missing backend")

    # --- executed-evidence labels ---
    def test_placeholder_or_host_only_labels_rejected(self):
        labels = ["rustc (record at run time)",
                  "host projection (not executed wasm)",
                  "host smoke (not executed RV64IM)",
                  "host projection", "host smoke"]
        for field in ("execution", "toolchain"):
            for label in labels:
                with self.subTest(field=field, label=label):
                    self.assert_problem(
                        self.run_files(self.all_files(
                            {"wasm32": synth_lines(
                                "wasm32", header_over={field: label})})),
                        f"wasm32: header {field} is placeholder/host-only "
                        "evidence")

    def test_empty_or_non_string_labels_rejected(self):
        for field in ("execution", "toolchain"):
            for value in ("", None, 5, ["native"]):
                with self.subTest(field=field, value=value):
                    self.assert_problem(
                        self.run_files(self.all_files(
                            {"wasm32": synth_lines(
                                "wasm32", header_over={field: value})})),
                        f"wasm32: header {field} missing, empty, or not a "
                        "string")


if __name__ == "__main__":
    unittest.main()
