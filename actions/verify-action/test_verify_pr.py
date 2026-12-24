#!/usr/bin/env python3
"""End-to-end offline tests for actions/verify-action/verify_pr.py,
driving the REAL compiled `qor_verify_cli` binary (no mocks for the
cryptographic legs, no network, no spend). Wrapper-only consistency
tests patch `subprocess.run` inside the imported module.

setUpModule builds the binary with the non-default `fixture` feature —
that feature alone compiles the `--emit-fixture` signer, so fixtures
exercise REAL ML-DSA-44 C2SP / hybrid-PQ composite (`mldsa65-ed25519-
sha512`, `0x0201`) / Ed25519 / DSSE cryptography:

    cargo build --locked -p qor-anchor --features fixture --bin qor_verify_cli

The binary is located via $QOR_VERIFY_CLI or
<repo>/target/debug/qor_verify_cli[.exe].

Run:  python3 -m unittest actions/verify-action/test_verify_pr.py
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
VECTORS = os.path.join(REPO, "docs", "specs", "v2", "vectors",
                       "anchor_v2_vectors.json")


def cli_path():
    env = os.environ.get("QOR_VERIFY_CLI", "").strip()
    if env:
        return env
    exe = "qor_verify_cli.exe" if os.name == "nt" else "qor_verify_cli"
    return os.path.join(REPO, "target", "debug", exe)


def load_json(path):
    with open(path, "rb") as fh:
        return json.load(fh)


def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)


def load_verify_pr():
    spec = importlib.util.spec_from_file_location(
        "verify_pr", os.path.join(HERE, "verify_pr.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_verify(env_overrides):
    env = dict(os.environ)
    env.update(env_overrides)
    return subprocess.run(
        [sys.executable, os.path.join(HERE, "verify_pr.py")],
        capture_output=True, text=True, env=env, timeout=180,
    )


def setUpModule():
    # The `fixture` feature gates --emit-fixture; build it once here so
    # every test runs against the real binary (never class-skipped).
    subprocess.run(
        ["cargo", "build", "--locked", "-p", "qor-anchor",
         "--features", "fixture", "--bin", "qor_verify_cli"],
        cwd=REPO, check=True, timeout=600,
        env={**os.environ, "CARGO_TERM_COLOR": "never"},
    )


class VerifyPrE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cli = cli_path()
        if not os.path.isfile(cls.cli):
            raise AssertionError(f"qor_verify_cli not built: {cls.cli}")
        cls.tmp = tempfile.mkdtemp(prefix="qor_t0277_")
        cls.fixtures = os.path.join(cls.tmp, "fixtures")
        mk = subprocess.run(
            [cls.cli, "--emit-fixture", cls.fixtures],
            capture_output=True, text=True, timeout=120)
        if mk.returncode != 0:
            raise AssertionError(f"fixture emission failed: {mk.stderr}")
        cls.bundle = os.path.join(cls.fixtures, "bundle.json")
        cls.bundle_ed25519 = os.path.join(cls.fixtures, "bundle_ed25519.json")
        cls.bundle_bad_railb = os.path.join(
            cls.fixtures, "bundle_bad_railb.json")
        cls.anchor = os.path.join(cls.fixtures, "anchor.json")
        cls.policy = os.path.join(cls.fixtures, "policy.json")
        cls.policy_ed25519 = os.path.join(
            cls.fixtures, "policy_ed25519.json")
        cls.trust = os.path.join(cls.fixtures, "trust.json")

    def env(self, bundle=None, policy=None, trust=None, extra=None):
        e = {
            "QOR_BUNDLE": bundle or self.bundle,
            "QOR_POLICY": policy or self.policy,
            "QOR_TRUST": trust or self.trust,
            "QOR_VSA_OUTPUT": os.path.join(self.tmp, "vsa.json"),
            "QOR_CLI_BINARY": self.cli,
            "GITHUB_OUTPUT": os.path.join(self.tmp, "gh_out.txt"),
            "GITHUB_STEP_SUMMARY": os.path.join(self.tmp, "gh_sum.md"),
        }
        if extra:
            e.update(extra)
        for p in (e["QOR_VSA_OUTPUT"], e["GITHUB_OUTPUT"],
                  e["GITHUB_STEP_SUMMARY"]):
            if os.path.exists(p):
                os.remove(p)
        return e

    def test_valid_bundle_passes(self):
        env = self.env()
        proc = run_verify(env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        vsa = load_json(env["QOR_VSA_OUTPUT"])
        self.assertEqual(vsa["_type"], "https://in-toto.io/Statement/v1")
        self.assertEqual(vsa["predicateType"],
                         "https://slsa.dev/verification_summary/v1")
        pred = vsa["predicate"]
        self.assertEqual(pred["verificationResult"], "PASSED")
        self.assertEqual(pred["verdict"], "VERIFIED_ANCHORED_PQ")
        self.assertTrue(pred["honestLimits"].strip())
        self.assertTrue(pred["verifier"]["id"].strip())
        self.assertRegex(pred["timeVerified"],
                         r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(len(vsa["subject"][0]["digest"]["sha256"]), 64)
        from pathlib import Path
        out = Path(env["GITHUB_OUTPUT"]).read_text()
        self.assertIn("verdict=VERIFIED_ANCHORED_PQ", out)
        summary = Path(env["GITHUB_STEP_SUMMARY"]).read_text()
        self.assertIn("Honest limits:", summary)

    def test_forged_checkpoint_signature_byte_fails_closed(self):
        # Flip one byte inside the real ML-DSA-44 cosignature blob.
        bundle = load_json(self.bundle)
        text = bundle["anchor"]["rail_a"]["checkpoint_texts"][0]
        bad = text[:-2] + ("AA" if not text.endswith("AA") else "BB")
        bundle["anchor"]["rail_a"]["checkpoint_texts"][0] = bad
        forged = os.path.join(self.tmp, "forged.json")
        write_json(forged, bundle)
        env = self.env(bundle=forged)
        proc = run_verify(env)
        self.assertNotEqual(proc.returncode, 0)
        vsa = load_json(env["QOR_VSA_OUTPUT"])
        self.assertEqual(vsa["predicate"]["verificationResult"], "FAILED")
        self.assertEqual(vsa["predicate"]["verdict"],
                         "FAIL_ANCHOR_QUORUM_UNMET")

    def test_ed25519_only_session_never_pq_grade(self):
        # B2 regression: a fully checked Ed25519-only session envelope
        # (trusted signer, valid signature, correct seal_root binding)
        # over a PQ-signed anchor can NEVER earn VERIFIED_ANCHORED_PQ —
        # classical-only evidence under the PQ gate is a downgrade.
        env = self.env(bundle=self.bundle_ed25519)
        proc = run_verify(env)
        self.assertNotEqual(proc.returncode, 0)
        vsa = load_json(env["QOR_VSA_OUTPUT"])
        self.assertEqual(vsa["predicate"]["verificationResult"], "FAILED")
        self.assertEqual(vsa["predicate"]["verdict"],
                         "FAIL_DOWNGRADE_FORBIDDEN")

    def test_failed_rail_b_receipt_no_pq_credit(self):
        # B2 round-4 regression: a classical-only (0x04 Ed25519) rail-A
        # quorum plus an OPTIONAL rail_b_receipt whose delegate signature
        # fails `pq::verify` must NEVER earn PQ anchor credit — presence
        # of a failed receipt is not PQ-signed evidence.
        env = self.env(bundle=self.bundle_bad_railb,
                       policy=self.policy_ed25519)
        proc = run_verify(env)
        self.assertNotEqual(proc.returncode, 0)
        vsa = load_json(env["QOR_VSA_OUTPUT"])
        self.assertEqual(vsa["predicate"]["verificationResult"], "FAILED")
        self.assertEqual(vsa["predicate"]["verdict"],
                         "FAIL_DOWNGRADE_FORBIDDEN")

    def test_forged_session_signature_fails_closed(self):
        # Corrupt the DSSE session-envelope signature: the chain leg
        # must fail closed as FAIL_SIG_INVALID — never the top grade.
        bundle = load_json(self.bundle)
        env_sig = bundle["session_envelope"]["signatures"][0]["sig"]
        bundle["session_envelope"]["signatures"][0]["sig"] = (
            env_sig[:-2] + ("AA" if not env_sig.endswith("AA") else "BB"))
        forged = os.path.join(self.tmp, "badenv.json")
        write_json(forged, bundle)
        env = self.env(bundle=forged)
        proc = run_verify(env)
        self.assertNotEqual(proc.returncode, 0)
        vsa = load_json(env["QOR_VSA_OUTPUT"])
        self.assertEqual(vsa["predicate"]["verificationResult"], "FAILED")
        self.assertEqual(vsa["predicate"]["verdict"], "FAIL_SIG_INVALID")

    def test_anchor_receipt_without_session_chain_abstains(self):
        # A checked anchor receipt without a checked session envelope
        # can never reach VERIFIED_ANCHORED_PQ (zero verdict inflation).
        bundle = load_json(self.bundle)
        del bundle["session_envelope"]
        bare = os.path.join(self.tmp, "nochain.json")
        write_json(bare, bundle)
        env = self.env(bundle=bare)
        proc = run_verify(env)
        self.assertNotEqual(proc.returncode, 0)
        vsa = load_json(env["QOR_VSA_OUTPUT"])
        self.assertEqual(vsa["predicate"]["verificationResult"], "FAILED")
        self.assertEqual(vsa["predicate"]["verdict"], "ABSTAIN_UNCERTAIN")

    def test_unsigned_rail_b_evidence_fails_closed(self):
        # B1 regression: the corpus `pol_railb_ok` vector is STRUCTURAL
        # rail-B evidence (zero delegate signatures). A RailB-quorum
        # policy must reject it — it can never yield VERIFIED_ANCHORED_PQ.
        vec = None
        for v in load_json(VECTORS)["vectors"]:
            if v.get("name") == "pol_railb_ok":
                vec = v
        self.assertIsNotNone(vec)
        bundle = os.path.join(self.tmp, "railb_structural.json")
        write_json(bundle, {"anchor": vec["anchor"]})
        policy = os.path.join(self.tmp, "railb_policy.json")
        write_json(policy, vec["policy"])
        env = self.env(bundle=bundle, policy=policy)
        proc = run_verify(env)
        self.assertNotEqual(proc.returncode, 0)
        vsa = load_json(env["QOR_VSA_OUTPUT"])
        self.assertEqual(vsa["predicate"]["verificationResult"], "FAILED")
        self.assertEqual(vsa["predicate"]["verdict"],
                         "FAIL_ANCHOR_QUORUM_UNMET")

    def test_malformed_policy_fails(self):
        bad = os.path.join(self.tmp, "bad_policy.json")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write('{"schema":"qor.anchor_policy.v2"')  # truncated
        env = self.env(policy=bad)
        proc = run_verify(env)
        self.assertNotEqual(proc.returncode, 0)

    def test_stale_vsa_never_reused(self):
        # Plant a passing VSA at the output path; a subsequent failing
        # run must never surface it.
        env = self.env()
        proc = run_verify(env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(os.path.isfile(env["QOR_VSA_OUTPUT"]))
        stale = load_json(env["QOR_VSA_OUTPUT"])
        self.assertEqual(stale["predicate"]["verificationResult"], "PASSED")

        malformed = os.path.join(self.tmp, "malformed.json")
        with open(malformed, "w", encoding="utf-8") as fh:
            fh.write('{"anchor":{"schema":"qor.anchor.v2"')  # truncated
        proc = run_verify(env | {"QOR_BUNDLE": malformed})
        self.assertNotEqual(proc.returncode, 0)
        # The stale PASSED VSA must be gone (or provably non-passing).
        if os.path.isfile(env["QOR_VSA_OUTPUT"]):
            after = load_json(env["QOR_VSA_OUTPUT"])
            self.assertNotEqual(
                after["predicate"]["verificationResult"], "PASSED",
                "stale PASSED VSA survived a failing run")

    def test_missing_bundle_clears_stale_vsa(self):
        # B3: a pre-existing PASSED VSA must be unlinked at the very
        # start — a missing-bundle exit must remove it before the
        # input-existence check bails out.
        env = self.env()
        proc = run_verify(env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(os.path.isfile(env["QOR_VSA_OUTPUT"]))
        self.assertEqual(load_json(env["QOR_VSA_OUTPUT"])
                         ["predicate"]["verificationResult"], "PASSED")

        proc = run_verify(env | {"QOR_BUNDLE":
                                 os.path.join(self.tmp, "no_such.json")})
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(os.path.exists(env["QOR_VSA_OUTPUT"]),
                         "stale PASSED VSA survived a missing-bundle run")

    def test_inconsistent_vsa_rejected(self):
        # Wrapper-only: a subprocess emitting PASSED alongside
        # FAIL_ANCHOR_QUORUM_UNMET must be rejected fail closed even
        # when the child exits 0.
        mod = load_verify_pr()
        bad_vsa = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "x",
                         "digest": {"sha256": "00" * 32}}],
            "predicateType": "https://slsa.dev/verification_summary/v1",
            "predicate": {
                "verifier": {"id": "stub"},
                "timeVerified": "2026-12-21T00:00:00Z",
                "verificationResult": "PASSED",
                "policy": {"uri": "p", "digest": {"sha256": "11" * 32}},
                "verdict": "FAIL_ANCHOR_QUORUM_UNMET",
                "honestLimits": "x",
                "verifiedLevels": [],
            },
        }
        env = self.env()

        class FakeProc:
            returncode = 0
            stderr = ""

        def fake_run(cmd, **_kw):
            out = cmd[cmd.index("--out-vsa") + 1]
            write_json(out, bad_vsa)
            return FakeProc()

        with mock.patch.dict(os.environ, env), \
                mock.patch.object(mod.subprocess, "run", fake_run):
            with self.assertRaises(SystemExit) as cm:
                mod.main()
        self.assertNotEqual(cm.exception.code, 0)
        out_path = env["GITHUB_OUTPUT"]
        if os.path.isfile(out_path):
            with open(out_path, encoding="utf-8") as fh:
                self.assertNotIn("VERIFIED_ANCHORED_PQ", fh.read())

    def test_outputs_written_on_failure(self):
        # Even a failing run must emit verdict + VSA path + summary.
        bundle = load_json(self.bundle)
        # Claim a different session root than the checkpoint commits -
        # the subject-binding check must reject it.
        bundle["anchor"]["session_root_sha256"] = "11" * 32
        bad = os.path.join(self.tmp, "tampered.json")
        write_json(bad, bundle)
        env = self.env(bundle=bad)
        proc = run_verify(env)
        self.assertNotEqual(proc.returncode, 0)
        from pathlib import Path
        out = Path(env["GITHUB_OUTPUT"]).read_text()
        self.assertIn("verdict=", out)
        self.assertIn("vsa-path=", out)
        self.assertTrue(os.path.isfile(env["GITHUB_STEP_SUMMARY"]))


if __name__ == "__main__":
    unittest.main()
