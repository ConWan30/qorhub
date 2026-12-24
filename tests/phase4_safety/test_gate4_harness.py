#!/usr/bin/env python3
"""Unit and CLI integration tests for Phase 4 Gate 4 safety harness.

Every failure assertion checks exact exception class, exact error_code,
and exact CLI exit code (never weak generic checks). Standard library only.
"""

from __future__ import annotations

import ast
import json
import os
import re
import tomllib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
HARNESS_DIR = REPO_ROOT / "scripts" / "phase4_safety"
RUN_GATE4 = HARNESS_DIR / "run_gate4.py"
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

from schema import (  # noqa: E402
    CONTINUOUS_FUZZ_JOB_IDS,
    MIRI_JOB_IDS,
    SUPPORTED_MIRI_CRATES,
    DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS,
    DEFAULT_FUZZ_SEED,
    EXIT_ARTIFACT_ERROR,
    EXIT_GATE_FAIL,
    EXIT_PASS,
    JOB_SCHEMA_VERSION,
    JOB_SPECS,
    PINNED_NIGHTLY_TOOLCHAIN,
    PINNED_STABLE_TOOLCHAIN,
    REQUIRED_JOB_IDS,
    ArtifactValidationError,
    ContradictoryArtifactError,
    DigestMismatchError,
    MissingRequiredJobError,
    SetupError,
    aggregate_results,
    sha256_bytes,
    validate_job_artifact,
)


def _build_pass_job(job_id: str, out_dir: Path) -> dict:
    spec = JOB_SPECS[job_id]
    cat = spec["category"]
    logs = out_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    log_rel = f"logs/{job_id}.log"
    payload = f"ok {job_id}\n".encode("utf-8")
    (out_dir / log_rel).write_bytes(payload)
    art = {
        "schema_version": JOB_SCHEMA_VERSION,
        "job_id": job_id,
        "category": cat,
        "satisfies_continuous_fuzz": spec["satisfies_continuous_fuzz"],
        "status": "PASS",
        "exit_code": 0,
        "command": ["echo", job_id],
        "toolchain": (
            PINNED_NIGHTLY_TOOLCHAIN
            if cat in {"continuous_fuzz", "miri", "sanitizer"}
            else PINNED_STABLE_TOOLCHAIN
        ),
        "duration_secs": 0.25,
        "tool_versions": {"rustc": "rustc 1.100.1"},
        "crashes": 0,
        "sanitizer_errors": 0,
        "leaks": 0,
        "residual_secret_bytes": 0,
        "blocker": None,
        "log_file": log_rel,
        "log_sha256": sha256_bytes(payload),
    }
    if cat == "continuous_fuzz":
        art["target"] = spec["target"]
        art["seed"] = DEFAULT_FUZZ_SEED
        art["max_total_time_secs"] = DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS
    return art


def _write_matrix(out_dir: Path, overrides: dict | None = None, omit: set | None = None) -> list:
    jobs_dir = out_dir / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    overrides = overrides or {}
    omit = omit or set()
    arts = []
    for jid in REQUIRED_JOB_IDS:
        if jid in omit:
            continue
        art = _build_pass_job(jid, out_dir)
        if jid in overrides:
            art.update(overrides[jid])
        (jobs_dir / f"{jid}.json").write_text(
            json.dumps(art, indent=2) + "\n", encoding="utf-8"
        )
        arts.append(art)
    return arts


class Gate4SchemaAndAggregationTests(unittest.TestCase):
    def test_full_pass_matrix_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            arts = _write_matrix(d)
            summary, rc = aggregate_results(arts, artifact_dir=d)
            self.assertEqual(rc, EXIT_PASS)
            self.assertEqual(summary["overall_status"], "PASS")
            self.assertEqual(summary["required_job_count"], len(REQUIRED_JOB_IDS))
            self.assertEqual(len(summary["passed_jobs"]), len(REQUIRED_JOB_IDS))
            self.assertFalse(summary["deterministic_replay"]["satisfies_continuous_fuzz"])
            self.assertEqual(summary["continuous_fuzz"]["passed_count"], 7)

    def test_missing_required_job_raises_exact_error_and_cli_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            arts = _write_matrix(d, omit={"continuous_fuzz_a2a_v1"})
            with self.assertRaises(MissingRequiredJobError) as ctx:
                aggregate_results(arts, artifact_dir=d)
            self.assertEqual(ctx.exception.error_code, "MISSING_REQUIRED_JOB")
            self.assertEqual(ctx.exception.exit_code, EXIT_ARTIFACT_ERROR)
            self.assertEqual(ctx.exception.missing_jobs, ("continuous_fuzz_a2a_v1",))

            proc = subprocess.run(
                [sys.executable, str(RUN_GATE4), "aggregate", "--artifacts-dir", str(d)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, EXIT_ARTIFACT_ERROR)
            err = json.loads(proc.stderr)
            self.assertEqual(err["error_code"], "MISSING_REQUIRED_JOB")
            self.assertEqual(err["exit_code"], EXIT_ARTIFACT_ERROR)

    def test_duplicate_job_id_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            arts = _write_matrix(d)
            arts.append(dict(arts[0]))
            with self.assertRaises(ArtifactValidationError) as ctx:
                aggregate_results(arts, artifact_dir=d)
            self.assertEqual(ctx.exception.error_code, "DUPLICATE_JOB_ID")
            self.assertEqual(ctx.exception.exit_code, EXIT_ARTIFACT_ERROR)

    def test_unknown_job_id_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            art = _build_pass_job("deterministic_replay_10k", d)
            art["job_id"] = "invented_job"
            with self.assertRaises(ArtifactValidationError) as ctx:
                validate_job_artifact(art, artifact_dir=d)
            self.assertEqual(ctx.exception.error_code, "UNKNOWN_JOB_ID")

    def test_bool_as_int_rejected(self) -> None:
        expected_codes = {
            "exit_code": "CONTRADICTORY_PASS_EXIT_CODE",
            "crashes": "INVALID_FIELD_TYPE",
            "sanitizer_errors": "INVALID_FIELD_TYPE",
            "leaks": "INVALID_FIELD_TYPE",
            "residual_secret_bytes": "INVALID_FIELD_TYPE",
        }
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for field, expected_code in expected_codes.items():
                art = _build_pass_job("deterministic_replay_10k", d)
                art[field] = False
                with self.assertRaises(ArtifactValidationError) as ctx:
                    validate_job_artifact(art, artifact_dir=d)
                self.assertEqual(ctx.exception.error_code, expected_code, field)

    def test_contradictory_pass_exit_code_and_counters_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            art_rc = _build_pass_job("deterministic_replay_10k", d)
            art_rc["exit_code"] = 1
            with self.assertRaises(ContradictoryArtifactError) as ctx:
                validate_job_artifact(art_rc, artifact_dir=d)
            self.assertEqual(ctx.exception.error_code, "CONTRADICTORY_PASS_EXIT_CODE")

            for counter in ("crashes", "sanitizer_errors", "leaks", "residual_secret_bytes"):
                art_c = _build_pass_job("wasm_zeroization_scan", d)
                art_c[counter] = 1
                with self.assertRaises(ContradictoryArtifactError) as ctx_c:
                    validate_job_artifact(art_c, artifact_dir=d)
                self.assertEqual(ctx_c.exception.error_code, "CONTRADICTORY_PASS_COUNTER")

    def test_replay_cannot_masquerade_as_continuous_fuzz(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            art = _build_pass_job("deterministic_replay_10k", d)
            art["satisfies_continuous_fuzz"] = True
            with self.assertRaises(ContradictoryArtifactError) as ctx:
                validate_job_artifact(art, artifact_dir=d)
            self.assertEqual(ctx.exception.error_code, "REPLAY_CONTINUOUS_CONFLATION")

    def test_unpinned_floating_nightly_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            art = _build_pass_job("continuous_fuzz_c2sp_v2", d)
            art["toolchain"] = "nightly"
            with self.assertRaises(ArtifactValidationError) as ctx:
                validate_job_artifact(art, artifact_dir=d)
            self.assertEqual(ctx.exception.error_code, "UNPINNED_TOOLCHAIN")

    def test_log_digest_mismatch_and_path_traversal_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            arts = _write_matrix(d)
            (d / arts[0]["log_file"]).write_text("modified bytes\n", encoding="utf-8")
            with self.assertRaises(DigestMismatchError) as ctx:
                aggregate_results(arts, artifact_dir=d)
            self.assertEqual(ctx.exception.error_code, "DIGEST_MISMATCH")
            self.assertEqual(ctx.exception.exit_code, EXIT_ARTIFACT_ERROR)

            art_trav = _build_pass_job("deterministic_replay_10k", d)
            art_trav["log_file"] = "../escape.log"
            with self.assertRaises(ArtifactValidationError) as ctx_t:
                validate_job_artifact(art_trav, artifact_dir=d)
            self.assertEqual(ctx_t.exception.error_code, "UNSAFE_LOG_PATH")

    def test_unmeasured_without_blocker_rejected_and_valid_unmeasured_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            art_bad = _build_pass_job("miri_core_lib", d)
            art_bad["status"] = "UNMEASURED"
            art_bad["exit_code"] = None
            art_bad["blocker"] = ""
            with self.assertRaises(ContradictoryArtifactError) as ctx:
                validate_job_artifact(art_bad, artifact_dir=d)
            self.assertEqual(ctx.exception.error_code, "UNMEASURED_MISSING_BLOCKER")

            arts = _write_matrix(
                d,
                overrides={
                    "miri_core_lib": {
                        "status": "UNMEASURED",
                        "exit_code": None,
                        "blocker": "cargo-miri unavailable",
                    }
                },
            )
            summary, rc = aggregate_results(arts, artifact_dir=d)
            self.assertEqual(rc, EXIT_GATE_FAIL)
            self.assertEqual(summary["overall_status"], "UNMEASURED")
            self.assertEqual(summary["unmeasured_jobs"], ["miri_core_lib"])

    def test_fail_job_causes_gate_fail_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            arts = _write_matrix(
                d,
                overrides={
                    "asan_lsan_native_ffi": {
                        "status": "FAIL",
                        "exit_code": 1,
                        "leaks": 1,
                    }
                },
            )
            summary, rc = aggregate_results(arts, artifact_dir=d)
            self.assertEqual(rc, EXIT_GATE_FAIL)
            self.assertEqual(summary["overall_status"], "FAIL")
            self.assertEqual(summary["failed_jobs"], ["asan_lsan_native_ffi"])

    def test_repo_fuzz_targets_and_seed_corpora_present(self) -> None:
        self.assertEqual(len(CONTINUOUS_FUZZ_JOB_IDS), 7)
        for jid in CONTINUOUS_FUZZ_JOB_IDS:
            spec = JOB_SPECS[jid]
            fuzz_dir = REPO_ROOT / spec["fuzz_dir"]
            cargo_toml = fuzz_dir / "Cargo.toml"
            target_rs = fuzz_dir / "fuzz_targets" / f"{spec['target']}.rs"
            corpus_dir = REPO_ROOT / spec["corpus_dir"]

            self.assertTrue(cargo_toml.is_file(), f"missing {cargo_toml}")
            self.assertIn(f'name = "{spec["target"]}"', cargo_toml.read_text(encoding="utf-8"))
            self.assertTrue(target_rs.is_file(), f"missing {target_rs}")
            self.assertTrue(corpus_dir.is_dir(), f"missing {corpus_dir}")
            seeds = [p for p in corpus_dir.iterdir() if p.is_file()]
            self.assertGreaterEqual(len(seeds), 1, f"empty corpus {corpus_dir}")

    def test_cli_negative_control_subcommand_exits_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(RUN_GATE4), "negative-control"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, EXIT_PASS, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["all_passed"])
        self.assertEqual(len(payload["negative_controls"]), 5)
        for item in payload["negative_controls"]:
            self.assertTrue(item["passed"], f"negative control failed: {item}")


    def test_skip_aggregate_unmeasured_job_exits_1(self) -> None:
        # Force an unavailable nightly toolchain so the continuous fuzz target
        # is deterministically UNMEASURED even on hosts that have the default
        # pinned nightly and cargo-fuzz installed; --skip-aggregate must not
        # report success for it.
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [
                    sys.executable, str(RUN_GATE4), "run",
                    "--out-dir", tmp,
                    "--jobs", "continuous_fuzz_cbor_cose_v2",
                    "--nightly-toolchain", "nightly-1999-01-01",
                    "--skip-aggregate",
                ],
                capture_output=True,
                text=True,
            )
            art = json.loads(
                (Path(tmp) / "jobs" / "continuous_fuzz_cbor_cose_v2.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(art["status"], "UNMEASURED")
            self.assertIsNone(art["exit_code"])
            self.assertEqual(proc.returncode, EXIT_GATE_FAIL, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(
                payload["not_passed"], {"continuous_fuzz_cbor_cose_v2": "UNMEASURED"}
            )
            self.assertEqual(payload["exit_code"], EXIT_GATE_FAIL)

    def test_skip_aggregate_pass_job_exits_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [
                    sys.executable, str(RUN_GATE4), "run",
                    "--out-dir", tmp,
                    "--jobs", "deterministic_replay_10k",
                    "--skip-aggregate",
                ],
                capture_output=True,
                text=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(
                payload["job_statuses"], {"deterministic_replay_10k": "PASS"}
            )
            self.assertEqual(payload["not_passed"], {})
            self.assertEqual(proc.returncode, EXIT_PASS, proc.stdout + proc.stderr)

    def test_skip_aggregate_fail_status_exits_1(self) -> None:
        import run_gate4

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            fail_art = _build_pass_job("deterministic_replay_10k", d)
            fail_art["status"] = "FAIL"
            fail_art["exit_code"] = 101
            original = run_gate4.run_job
            run_gate4.run_job = lambda *a, **k: dict(fail_art)
            import contextlib
            import io

            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out):
                    rc = run_gate4.main(
                        [
                            "run", "--out-dir", str(d),
                            "--jobs", "deterministic_replay_10k",
                            "--skip-aggregate",
                        ]
                    )
            finally:
                run_gate4.run_job = original
            self.assertEqual(rc, EXIT_GATE_FAIL)
            payload = json.loads(out.getvalue())
            self.assertEqual(
                payload["not_passed"], {"deterministic_replay_10k": "FAIL"}
            )

    def test_skip_aggregate_invalid_artifact_exits_2(self) -> None:
        import contextlib
        import io
        import run_gate4

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            bad = _build_pass_job("deterministic_replay_10k", d)
            bad["residual_secret_bytes"] = 4  # contradicts status PASS
            original = run_gate4.run_job
            run_gate4.run_job = lambda *a, **k: dict(bad)
            err = io.StringIO()
            try:
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    rc = run_gate4.main(
                        [
                            "run", "--out-dir", str(d),
                            "--jobs", "deterministic_replay_10k",
                            "--skip-aggregate",
                        ]
                    )
            finally:
                run_gate4.run_job = original
            self.assertEqual(rc, EXIT_ARTIFACT_ERROR)
            payload = json.loads(err.getvalue())
            self.assertEqual(payload["error_code"], "CONTRADICTORY_PASS_COUNTER")
            self.assertEqual(payload["exit_code"], EXIT_ARTIFACT_ERROR)

    def test_invalid_run_options_exit_2_structured(self) -> None:
        cases = [
            (["--fuzz-max-time", "0"], "--fuzz-max-time must be >= 1, got 0"),
            (["--fuzz-max-time", "-5"], "--fuzz-max-time must be >= 1, got -5"),
            (["--fuzz-seed", "-1"], "--fuzz-seed must be >= 0, got -1"),
            (
                ["--nightly-toolchain", "nightly"],
                "--nightly-toolchain must be a pinned nightly date (nightly-YYYY-MM-DD), got 'nightly'",
            ),
            (
                ["--fuzz-max-time", "abc"],
                "argument --fuzz-max-time: invalid int value: 'abc'",
            ),
        ]
        for extra, message in cases:
            with tempfile.TemporaryDirectory() as tmp:
                proc = subprocess.run(
                    [
                        sys.executable, str(RUN_GATE4), "run",
                        "--out-dir", tmp,
                        "--jobs", "continuous_fuzz_jcs_v2",
                        "--skip-aggregate",
                        *extra,
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, EXIT_ARTIFACT_ERROR, extra)
                payload = json.loads(proc.stderr)
                expected_code = (
                    "INVALID_CLI_ARGS" if extra[1] == "abc" else "SETUP_ERROR"
                )
                self.assertEqual(payload["error_code"], expected_code, extra)
                self.assertEqual(payload["exit_code"], EXIT_ARTIFACT_ERROR)
                self.assertEqual(payload["message"], message)
                self.assertFalse((Path(tmp) / "jobs").exists(), extra)

    def test_subprocess_timeout_returns_structured_fail(self) -> None:
        import run_gate4

        rc, _elapsed, log = run_gate4._run_subprocess(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            REPO_ROOT,
            timeout=1,
        )
        self.assertEqual(rc, run_gate4.TIMEOUT_EXIT_CODE)
        self.assertEqual(run_gate4.TIMEOUT_EXIT_CODE, 124)
        self.assertIn("[TIMEOUT] command exceeded 1s and was killed", log)

    def test_load_artifacts_rejects_non_utf8_and_unreadable(self) -> None:
        import run_gate4

        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            _write_matrix(d)
            target = d / "jobs" / "deterministic_replay_10k.json"
            target.write_bytes(b"\xff\xfe{\"a\": 1}")
            with self.assertRaises(SetupError) as ctx:
                run_gate4.load_artifacts_from_dir(d)
            self.assertEqual(ctx.exception.error_code, "SETUP_ERROR")
            self.assertEqual(ctx.exception.exit_code, EXIT_ARTIFACT_ERROR)
            self.assertTrue(
                str(ctx.exception).startswith(
                    "deterministic_replay_10k.json is not valid UTF-8:"
                ),
                str(ctx.exception),
            )

            proc = subprocess.run(
                [sys.executable, str(RUN_GATE4), "aggregate", "--artifacts-dir", str(d)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, EXIT_ARTIFACT_ERROR)
            self.assertEqual(json.loads(proc.stderr)["error_code"], "SETUP_ERROR")

        if os.name == "posix" and os.geteuid() != 0:
            with tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp)
                _write_matrix(d)
                target = d / "jobs" / "deterministic_replay_10k.json"
                target.chmod(0)
                try:
                    with self.assertRaises(SetupError) as ctx2:
                        run_gate4.load_artifacts_from_dir(d)
                finally:
                    target.chmod(0o644)
                self.assertEqual(ctx2.exception.error_code, "SETUP_ERROR")
                self.assertTrue(
                    str(ctx2.exception).startswith(
                        "cannot read deterministic_replay_10k.json:"
                    ),
                    str(ctx2.exception),
                )

    def test_asan_missing_rust_src_is_unmeasured(self) -> None:
        import run_gate4

        versions = {
            "pinned_nightly": PINNED_NIGHTLY_TOOLCHAIN,
            "rust-src": "unavailable",
        }
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            art = run_gate4.run_job(
                "asan_lsan_native_ffi",
                REPO_ROOT,
                d,
                versions,
                PINNED_NIGHTLY_TOOLCHAIN,
                DEFAULT_FUZZ_SEED,
                DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS,
            )
            self.assertEqual(art["status"], "UNMEASURED")
            self.assertIsNone(art["exit_code"])
            self.assertEqual(
                art["blocker"],
                "required tool(s) unavailable locally: rust-src component for "
                f"{PINNED_NIGHTLY_TOOLCHAIN} (needed for -Z build-std)",
            )
            validate_job_artifact(art, artifact_dir=d)

    def test_wasm_command_passes_artifact_path(self) -> None:
        import run_gate4

        with tempfile.TemporaryDirectory() as tmp:
            art = run_gate4.run_job(
                "wasm_zeroization_scan",
                REPO_ROOT,
                Path(tmp),
                {"node": "v24.24.0", "wasm32-unknown-unknown": "unavailable"},
                PINNED_NIGHTLY_TOOLCHAIN,
                DEFAULT_FUZZ_SEED,
                DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS,
            )
            expected = str(
                REPO_ROOT / "target" / "wasm32-unknown-unknown" / "release"
                / "qor_verify_wasm.wasm"
            )
            self.assertEqual(
                art["command"],
                ["node", "crates/qor-verify-wasm/tests/zeroize_linear_memory.mjs", expected],
            )


    def _capture_asan_invocation(self, base_env: dict) -> tuple:
        import run_gate4
        from unittest import mock

        captured: dict = {}

        def fake_run(cmd, cwd, env=None, timeout=1800, stream=False):
            captured["cmd"] = list(cmd)
            captured["env"] = dict(env or {})
            return 0, 0.01, "test result: ok. 1 passed; 0 failed\n"

        versions = {
            "pinned_nightly": PINNED_NIGHTLY_TOOLCHAIN,
            "rust-src": "installed",
        }
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            with mock.patch.dict(os.environ, base_env, clear=True), mock.patch.object(
                run_gate4, "_run_subprocess", side_effect=fake_run
            ):
                art = run_gate4.run_job(
                    "asan_lsan_native_ffi",
                    REPO_ROOT,
                    d,
                    versions,
                    PINNED_NIGHTLY_TOOLCHAIN,
                    DEFAULT_FUZZ_SEED,
                    DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS,
                )
            validate_job_artifact(art, artifact_dir=d)
        self.assertIn("cmd", captured)
        return captured["cmd"], captured["env"], art

    def test_asan_sanitizer_flags_are_target_scoped_not_host_rustflags(self) -> None:
        target_var = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
        cmd, env, art = self._capture_asan_invocation({})
        self.assertEqual(art["status"], "PASS")
        self.assertIn("--target", cmd)
        self.assertEqual(cmd[cmd.index("--target") + 1], "x86_64-unknown-linux-gnu")
        self.assertEqual(env.get(target_var), "-Z sanitizer=address")
        self.assertNotIn("RUSTFLAGS", env)
        self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", env)
        self.assertEqual(env.get("ASAN_OPTIONS"), "detect_leaks=1:halt_on_error=1")
        for crate in ("qor-verify-core", "qor_core", "qor-lounge-a2a", "qorlounge-d"):
            self.assertIn(crate, cmd)

    def test_asan_inherited_host_sanitizer_flags_are_stripped(self) -> None:
        target_var = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
        _, env, _ = self._capture_asan_invocation(
            {
                "RUSTFLAGS": "-C debuginfo=1 -Z sanitizer=address",
                "CARGO_ENCODED_RUSTFLAGS": "-C\x1fdebuginfo=1\x1f-Zsanitizer=leak",
                "RUSTDOCFLAGS": "-Z sanitizer=address --cfg docs",
            }
        )
        self.assertEqual(env.get("RUSTFLAGS"), "-C debuginfo=1")
        self.assertEqual(env.get("CARGO_ENCODED_RUSTFLAGS"), "-C\x1fdebuginfo=1")
        self.assertEqual(env.get("RUSTDOCFLAGS"), "--cfg docs")
        # Encoded host flags take precedence over plain RUSTFLAGS for the
        # target when no target-specific variable is set, so they are kept.
        self.assertEqual(env.get(target_var), "-C debuginfo=1 -Z sanitizer=address")
        for var in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTDOCFLAGS"):
            self.assertNotIn("sanitizer", env.get(var, ""))

    def test_asan_existing_target_rustflags_are_preserved(self) -> None:
        target_var = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
        _, env, _ = self._capture_asan_invocation(
            {
                target_var: "-C target-cpu=x86-64-v2",
                "RUSTFLAGS": "-C debuginfo=1",
            }
        )
        self.assertEqual(
            env.get(target_var),
            "-C target-cpu=x86-64-v2 -Z sanitizer=address",
        )
        self.assertNotIn("RUSTFLAGS", env)

        _, env, _ = self._capture_asan_invocation({"RUSTFLAGS": "-C debuginfo=1"})
        self.assertEqual(env.get(target_var), "-C debuginfo=1 -Z sanitizer=address")
        self.assertNotIn("RUSTFLAGS", env)

    def _capture_asan_calls(self, results: list) -> tuple:
        import run_gate4
        from unittest import mock

        calls: list = []
        pending = list(results)

        def fake_run(cmd, cwd, env=None, timeout=1800, stream=False):
            calls.append({"cmd": list(cmd), "env": dict(env or {})})
            rc = pending.pop(0) if pending else 0
            return rc, 0.5, f"output for {' '.join(cmd)}\n"

        versions = {
            "pinned_nightly": PINNED_NIGHTLY_TOOLCHAIN,
            "rust-src": "installed",
        }
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(
                run_gate4, "_run_subprocess", side_effect=fake_run
            ):
                art = run_gate4.run_job(
                    "asan_lsan_native_ffi",
                    REPO_ROOT,
                    d,
                    versions,
                    PINNED_NIGHTLY_TOOLCHAIN,
                    DEFAULT_FUZZ_SEED,
                    DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS,
                )
            validate_job_artifact(art, artifact_dir=d)
            log = (d / art["log_file"]).read_text(encoding="utf-8")
        return calls, art, log

    def test_asan_prebuilds_qorlounge_mcp_for_target_before_tests(self) -> None:
        calls, art, log = self._capture_asan_calls([0, 0])
        self.assertEqual(len(calls), 2)
        prebuild = calls[0]
        self.assertEqual(
            prebuild["cmd"],
            [
                "cargo",
                f"+{PINNED_NIGHTLY_TOOLCHAIN}",
                "build",
                "-Z",
                "build-std",
                "--locked",
                "--target",
                "x86_64-unknown-linux-gnu",
                "-p",
                "qorlounge-mcp",
            ],
        )
        target_var = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
        self.assertEqual(prebuild["env"].get(target_var), "-Z sanitizer=address")
        self.assertNotIn("RUSTFLAGS", prebuild["env"])
        self.assertEqual(prebuild["env"], calls[1]["env"])
        test_cmd = calls[1]["cmd"]
        self.assertEqual(test_cmd[:3], ["cargo", f"+{PINNED_NIGHTLY_TOOLCHAIN}", "test"])
        self.assertEqual(test_cmd[test_cmd.index("--target") + 1], "x86_64-unknown-linux-gnu")
        self.assertIn("qorlounge-d", test_cmd)
        self.assertEqual(art["command"], test_cmd)
        self.assertEqual(art["status"], "PASS")
        self.assertEqual(art["exit_code"], 0)
        self.assertIn("ASAN/LSAN prebuild:", log)

    def test_asan_prebuild_failure_fails_closed_without_running_tests(self) -> None:
        calls, art, log = self._capture_asan_calls([101])
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["cmd"][2], "build")
        self.assertEqual(art["status"], "FAIL")
        self.assertEqual(art["exit_code"], 101)
        self.assertEqual(art["sanitizer_errors"], 1)
        self.assertIn("(exit 101)", log)

    def test_phase3_locates_mcp_beside_daemon_binary(self) -> None:
        # The prebuild only helps if phase3.rs looks for qorlounge-mcp next to
        # CARGO_BIN_EXE_qorlounge-d and skips its nested build when present.
        src = (REPO_ROOT / "crates" / "qorlounge-d" / "tests" / "phase3.rs").read_text(
            encoding="utf-8"
        )
        self.assertIn('const DAEMON: &str = env!("CARGO_BIN_EXE_qorlounge-d");', src)
        self.assertIn(
            'Path::new(DAEMON).with_file_name(format!("qorlounge-mcp{}", env::consts::EXE_SUFFIX))',
            src,
        )
        self.assertIn("if !mcp.is_file() {", src)

    def _capture_miri_calls(
        self,
        results: list,
        *,
        job_id: str = "miri_core_lib",
        fake_stdout: str = "test result: ok. 13 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.00s\n",
    ) -> tuple:
        import run_gate4
        from unittest import mock

        calls: list = []
        pending = list(results)

        def fake_run(cmd, cwd, env=None, timeout=1800, stream=False):
            calls.append({"cmd": list(cmd), "env": dict(env or {}), "timeout": timeout})
            rc = pending.pop(0) if pending else 0
            return rc, 1.0, f"output for {' '.join(cmd)}\n{fake_stdout}"

        versions = {
            "pinned_nightly": PINNED_NIGHTLY_TOOLCHAIN,
            "cargo-miri": "miri",
        }
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            with mock.patch.object(run_gate4, "_run_subprocess", side_effect=fake_run):
                art = run_gate4.run_job(
                    job_id,
                    REPO_ROOT,
                    d,
                    versions,
                    PINNED_NIGHTLY_TOOLCHAIN,
                    DEFAULT_FUZZ_SEED,
                    DEFAULT_FUZZ_MAX_TOTAL_TIME_SECS,
                )
            validate_job_artifact(art, artifact_dir=d)
            log = (d / art["log_file"]).read_text(encoding="utf-8")
        return calls, art, log

    def test_miri_shard_runs_release_with_disable_isolation_and_report_time(self) -> None:
        import run_gate4

        calls, art, log = self._capture_miri_calls([0], job_id="miri_core_lib")
        self.assertEqual(len(calls), 1)
        expected_tail = ["--", "--test-threads=1", "-Z", "unstable-options", "--report-time"]
        self.assertEqual(
            calls[0]["cmd"],
            ["cargo", f"+{PINNED_NIGHTLY_TOOLCHAIN}", "miri", "test", "--release", "-p", "qor-verify-core", "--lib"]
            + expected_tail,
        )
        self.assertIn("-Zmiri-disable-isolation", calls[0]["env"].get("MIRIFLAGS", ""))
        self.assertLessEqual(calls[0]["timeout"], run_gate4.MIRI_TIMEOUT_SECS)
        self.assertEqual(art["status"], "PASS")
        self.assertEqual(art["exit_code"], 0)
        self.assertEqual(log.count("[miri] crate command exit=0"), 1)

    def test_miri_fails_closed_on_nonzero_exit_and_timeout(self) -> None:
        calls, art, _log = self._capture_miri_calls([101])
        self.assertEqual(len(calls), 1)
        self.assertEqual(art["status"], "FAIL")
        self.assertEqual(art["exit_code"], 101)

        calls_to, art_to, _log_to = self._capture_miri_calls([124])
        self.assertEqual(len(calls_to), 1)
        self.assertEqual(art_to["status"], "FAIL")
        self.assertEqual(art_to["exit_code"], 124)

    def test_miri_fails_closed_on_ignored_tests_or_missing_summary(self) -> None:
        _c1, art_ign, log_ign = self._capture_miri_calls(
            [0],
            fake_stdout="test result: ok. 12 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out;\n",
        )
        self.assertEqual(art_ign["status"], "FAIL")
        self.assertEqual(art_ign["exit_code"], 1)
        self.assertIn("ignored test(s)", log_ign)

        _c2, art_empty, log_empty = self._capture_miri_calls([0], fake_stdout="")
        self.assertEqual(art_empty["status"], "FAIL")
        self.assertEqual(art_empty["exit_code"], 1)
        self.assertIn("no 'test result:' summary", log_empty)

    def test_miri_shards_cover_all_supported_crate_targets_without_duplicates(self) -> None:
        expected_targets = set()
        for crate in SUPPORTED_MIRI_CRATES:
            expected_targets.add((crate, "--lib"))
            tests_dir = REPO_ROOT / "crates" / crate / "tests"
            for test_rs in sorted(tests_dir.glob("*.rs")):
                expected_targets.add((crate, test_rs.stem))

        covered: list = []
        for jid in MIRI_JOB_IDS:
            spec = JOB_SPECS[jid]
            crate = spec["crate"]
            self.assertIn(crate, SUPPORTED_MIRI_CRATES)
            args = list(spec["cargo_args"])
            i = 0
            while i < len(args):
                if args[i] == "--lib":
                    covered.append((crate, "--lib"))
                    i += 1
                elif args[i] == "--test":
                    covered.append((crate, args[i + 1]))
                    i += 2
                else:
                    self.fail(f"unexpected cargo_arg {args[i]!r} in {jid}")

        self.assertEqual(len(covered), len(set(covered)), "duplicate Miri shard target")
        self.assertEqual(set(covered), expected_targets)

    def test_workflow_miri_matrix_matches_schema_miri_job_ids(self) -> None:
        wf_text = (REPO_ROOT / ".github" / "workflows" / "phase4-safety.yml").read_text(
            encoding="utf-8"
        )
        wf_miri_ids = [
            line.strip().removeprefix("- ").strip()
            for line in wf_text.splitlines()
            if line.strip().startswith("- miri_")
        ]
        self.assertEqual(tuple(wf_miri_ids), MIRI_JOB_IDS)

    def test_every_cargo_dash_p_package_exists_in_workspace(self) -> None:
        """Every Cargo -p/--package name used by the harness or workflow exists.

        Package names come from [package] name in crates/*/Cargo.toml (and the
        standalone fuzz manifests). References are collected from the harness
        modules' AST (literal "-p"/"--package" entries in command lists, the
        element after them, and the crate-list constants expanded into -p
        flags) plus literal cargo -p NAME lines in the workflow.
        """
        workspace_names = set()
        manifests = sorted((REPO_ROOT / "crates").glob("*/Cargo.toml")) + sorted(
            (REPO_ROOT / "crates").glob("*/fuzz/Cargo.toml")
        )
        for manifest in manifests:
            data = tomllib.loads(manifest.read_text(encoding="utf-8"))
            workspace_names.add(data["package"]["name"])
        self.assertIn("qor_core", workspace_names)
        self.assertNotIn("qor-verify-c", workspace_names)

        crate_list_constants = {
            "SUPPORTED_MIRI_CRATES",
            "ASAN_LSAN_CRATES",
            "ASAN_LSAN_PREBUILD_PACKAGES",
        }
        referenced: dict[str, list[str]] = {}

        def add(name: str, where: str) -> None:
            referenced.setdefault(name, []).append(where)

        def literal_strings(node: ast.AST) -> list[str]:
            if isinstance(node, (ast.Tuple, ast.List)):
                return [
                    e.value
                    for e in node.elts
                    if isinstance(e, ast.Constant) and isinstance(e.value, str)
                ]
            return []

        sources = sorted(HARNESS_DIR.glob("*.py"))
        self.assertGreaterEqual(len(sources), 2)
        for src in sources:
            tree = ast.parse(src.read_text(encoding="utf-8"), filename=str(src))
            for node in ast.walk(tree):
                if isinstance(node, (ast.List, ast.Tuple)):
                    items = node.elts
                    for i, item in enumerate(items[:-1]):
                        if (
                            isinstance(item, ast.Constant)
                            and item.value in ("-p", "--package")
                        ):
                            nxt = items[i + 1]
                            if isinstance(nxt, ast.Constant):
                                add(nxt.value, f"{src.name}:{item.lineno}")
                            else:
                                # Dynamic value: must be the loop variable of a
                                # loop over a crate-list constant, whose members
                                # are checked below.
                                self.assertIsInstance(
                                    nxt, ast.Name, f"{src.name}: unsupported -p expression"
                                )
                                loops = [
                                    n
                                    for n in ast.walk(tree)
                                    if isinstance(n, ast.For)
                                    and isinstance(n.target, ast.Name)
                                    and n.target.id == nxt.id
                                    and n.lineno <= item.lineno <= (n.end_lineno or n.lineno)
                                ]
                                self.assertEqual(
                                    len(loops), 1, f"{src.name}:{item.lineno}: unresolved -p"
                                )
                                iterated = loops[0].iter
                                self.assertIsInstance(iterated, ast.Name)
                                self.assertIn(iterated.id, crate_list_constants)
                if isinstance(node, ast.Assign):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name) and tgt.id in crate_list_constants:
                            for name in literal_strings(node.value):
                                add(name, f"{src.name}:{tgt.id}")
                if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    if node.target.id in crate_list_constants and node.value is not None:
                        for name in literal_strings(node.value):
                            add(name, f"{src.name}:{node.target.id}")
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    for m in re.finditer(r"(?:^|\s)(?:-p|--package)[= ]([^\s]+)", node.value):
                        add(m.group(1), f"{src.name}:{node.lineno}")

        workflow = REPO_ROOT / ".github" / "workflows" / "phase4-safety.yml"
        for lineno, line in enumerate(workflow.read_text(encoding="utf-8").splitlines(), 1):
            if "cargo" not in line:
                continue
            for m in re.finditer(r"(?:^|\s)(?:-p|--package)[= ]([^\s]+)", line):
                add(m.group(1), f"phase4-safety.yml:{lineno}")

        self.assertIn("qor_core", referenced, referenced)
        self.assertIn("qor-verify-core", referenced, referenced)
        self.assertIn("qor-verify-wasm", referenced, referenced)
        missing = {
            name: where for name, where in referenced.items() if name not in workspace_names
        }
        self.assertEqual(missing, {}, f"unknown Cargo package name(s): {missing}")


if __name__ == "__main__":
    unittest.main()
