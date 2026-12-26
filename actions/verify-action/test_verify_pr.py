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

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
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


KEL_PUB = {
    "did:kel:builder": "ERERERERERERERERERERERERERERERERERERERERERE",
    "did:kel:witness": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
    "did:kel:reviewer": "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM",
    "did:kel:merge": "REREREREREREREREREREREREREREREREREREREREREQ",
    "did:kel:shared": "ERERERERERERERERERERERERERERERERERERERERERE",
    "did:kel:other": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
    "did:kel:third": "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM",
}


def kel_event(scid):
    return {
        "current_keys": [{"alg": "ed25519-strict", "pub_b64u": KEL_PUB.get(scid, KEL_PUB["did:kel:builder"])}],
        "current_threshold": "1",
        "event_type": "inception",
        "next_key_digests": ["sha256:" + "0" * 64],
        "next_threshold": "1",
        "prev_event_sha256": "0" * 64,
        "schema": "qorhub.kel.v2",
        "scid": scid,
        "seq": 0,
    }


def make_bundle_v2(builder, witness, reviewer, merge, head=None, tree=None):
    session = load_json(os.path.join(REPO, "web", "check", "samples", "v2", "session-128.json"))
    logs = {
        "BUILDER": [kel_event(builder)],
        "REVIEWER": [kel_event(reviewer)],
        "WITNESS": [kel_event(witness)],
    }
    if merge is not None:
        logs["MERGE_AUTHORITY"] = [kel_event(merge)]
    return {
        "head_sha": head or ("a" * 40),
        "kel_logs": logs,
        "schema": "qor.bundle.v2",
        "session": session,
        "tree_sha256": tree or ("b" * 64),
    }


def measure_tree_sha256(repo, head):
    tree = subprocess.check_output(
        ["git", "-C", repo, "rev-parse", "--verify", head + "^{tree}"],
        text=True).strip()
    blob = subprocess.check_output(["git", "-C", repo, "cat-file", "tree", tree])
    return hashlib.sha256(blob).hexdigest()


def write_policy(path, builder, witness, reviewer, merge):
    policy = {
        "schema": "qor.sod_policy.v1",
        "version": "1.0",
        "extension_uri": "https://qorhub.dev/a2a/extensions/qorlounge-governance/v1",
        "seats": [
            {"role": "BUILDER", "controller_did": "did:builder",
             "root_controllers": [{"kind": "KERI_KEL", "id": builder}]},
            {"role": "WITNESS", "controller_did": "did:witness",
             "root_controllers": [{"kind": "KERI_KEL", "id": witness}]},
            {"role": "REVIEWER", "controller_did": "did:reviewer",
             "root_controllers": [{"kind": "KERI_KEL", "id": reviewer}]},
            {"role": "MERGE_AUTHORITY", "controller_did": "did:merge",
             "root_controllers": [{"kind": "KERI_KEL", "id": merge}]},
        ],
        "required_roles": ["BUILDER", "WITNESS", "REVIEWER", "MERGE_AUTHORITY"],
        "high_risk_path_globs": [".qorhub/**"],
    }
    os.makedirs(os.path.dirname(path), exist_ok=True)
    write_json(path, policy)


class WaveW2SodAndBundle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="qor_w2_")
        subprocess.run(
            ["cargo", "build", "--locked", "-p", "qor-verify-wasm",
             "--bin", "qor_verify_bundle"],
            cwd=REPO, check=True, timeout=600,
            env={**os.environ, "CARGO_TERM_COLOR": "never"},
        )
        exe = "qor_verify_bundle.exe" if os.name == "nt" else "qor_verify_bundle"
        cls.cli = os.path.join(REPO, "target", "debug", exe)
        if not os.path.isfile(cls.cli):
            raise AssertionError("qor_verify_bundle not built")

    def _init_base_repo(self, builder, witness, reviewer, merge):
        repo = os.path.join(self.tmp, "repo-" + next(tempfile._get_candidate_names()))
        os.makedirs(os.path.join(repo, ".qorhub"))
        write_policy(os.path.join(repo, ".qorhub", "sod-policy.json"),
                     builder, witness, reviewer, merge)
        env = {**os.environ, "GIT_AUTHOR_NAME": "ConWan30",
               "GIT_AUTHOR_EMAIL": "218774523+ConWan30@users.noreply.github.com",
               "GIT_COMMITTER_NAME": "ConWan30",
               "GIT_COMMITTER_EMAIL": "218774523+ConWan30@users.noreply.github.com"}
        subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "add", ".qorhub/sod-policy.json"], cwd=repo,
                       check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "base policy"], cwd=repo,
                       check=True, capture_output=True, env=env)
        subprocess.run(["git", "branch", "-M", "main"], cwd=repo,
                       check=True, capture_output=True)
        subprocess.run(["git", "update-ref", "refs/remotes/origin/main", "HEAD"],
                       cwd=repo, check=True, capture_output=True)
        return repo

    def _pin_repo(self, repo):
        head = subprocess.check_output(
            ["git", "-C", repo, "rev-parse", "--verify", "HEAD"], text=True).strip()
        tree = measure_tree_sha256(repo, head)
        return head, tree

    def _policy_path(self, repo):
        path = os.path.join(repo, "caller-sod-policy.json")
        with open(os.path.join(repo, ".qorhub", "sod-policy.json"), encoding="utf-8") as fh:
            policy = json.load(fh)
        write_json(path, policy)
        return path

    def test_w2_sc_01_policy_self_override_fails_closed(self):
        repo = self._init_base_repo(
            "did:kel:builder", "did:kel:witness",
            "did:kel:reviewer", "did:kel:merge")
        head, tree = self._pin_repo(repo)
        # PR relaxes its own working-tree policy to an unregistered root set.
        write_policy(os.path.join(repo, ".qorhub", "sod-policy.json"),
                     "did:kel:other", "did:kel:witness",
                     "did:kel:third", "did:kel:merge")
        bundle = make_bundle_v2(
            "did:kel:other", "did:kel:witness",
            "did:kel:third", "did:kel:merge", head=head, tree=tree)
        bundle_path = os.path.join(repo, "bundle.json")
        write_json(bundle_path, bundle)
        env = {
            "QOR_BUNDLE": bundle_path,
            "QOR_BUNDLE_CLI": self.cli,
            "QOR_REPO_ROOT": repo,
            "QOR_HEAD_SHA": head,
            "QOR_TREE_SHA256": tree,
            "GITHUB_OUTPUT": os.path.join(repo, "gh_out.txt"),
            "GITHUB_STEP_SUMMARY": os.path.join(repo, "gh_sum.md"),
        }
        proc = run_verify(env)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(
            proc.stderr.strip().splitlines()[-1],
            "verify_pr: FAIL CLOSED — FAIL_SOD_VIOLATION: KEL_ROOT_UNREGISTERED",
        )
        # Working-tree policy is ignored; origin/main remains the pin.
        mod = load_verify_pr()
        policy, err = mod.load_base_pinned_sod_policy(repo)
        self.assertIsNone(err)
        roots, rerr = mod._policy_kel_roots(policy)
        self.assertIsNone(rerr)
        self.assertEqual(roots["BUILDER"], "did:kel:builder")
        self.assertEqual(roots["REVIEWER"], "did:kel:reviewer")

    def test_w2_sc_02_builder_reviewer_collision_is_sod_fail(self):
        repo = self._init_base_repo(
            "did:kel:builder", "did:kel:witness",
            "did:kel:reviewer", "did:kel:merge")
        head, tree = self._pin_repo(repo)
        bundle = make_bundle_v2(
            "did:kel:shared", "did:kel:witness",
            "did:kel:shared", "did:kel:merge", head=head, tree=tree)
        bundle_path = os.path.join(repo, "collide.json")
        write_json(bundle_path, bundle)
        env = {
            "QOR_BUNDLE": bundle_path,
            "QOR_BUNDLE_CLI": self.cli,
            "QOR_REPO_ROOT": repo,
            "QOR_HEAD_SHA": head,
            "QOR_TREE_SHA256": tree,
        }
        proc = run_verify(env)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(
            proc.stderr.strip().splitlines()[-1],
            "verify_pr: FAIL CLOSED — FAIL_SOD_VIOLATION: KEL_ROOT_COLLISION",
        )

    def test_w2_sc_03_csp_and_cli_wasm_verdict_parity(self):
        index = (Path(REPO) / "web" / "check" / "index.html").read_text(encoding="utf-8")
        csp = re.search(
            r'http-equiv="Content-Security-Policy"\s+content="([^"]+)"', index)
        self.assertIsNotNone(csp)
        directives = {}
        for part in csp.group(1).split(";"):
            part = part.strip()
            if not part:
                continue
            name, _, value = part.partition(" ")
            directives[name] = value.strip()
        self.assertEqual(directives.get("connect-src"), "'none'")
        repo = self._init_base_repo(
            "did:kel:builder", "did:kel:witness",
            "did:kel:reviewer", "did:kel:merge")
        head, tree = self._pin_repo(repo)
        policy_path = self._policy_path(repo)
        bundle_path = os.path.join(self.tmp, "happy-bundle.json")
        write_json(bundle_path, make_bundle_v2(
            "did:kel:builder", "did:kel:witness",
            "did:kel:reviewer", "did:kel:merge", head=head, tree=tree))
        cli = subprocess.run(
            [self.cli, "--bundle", bundle_path, "--policy", policy_path,
             "--head-sha", head, "--tree-sha256", tree],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(cli.returncode, 0, cli.stderr)
        cli_doc = json.loads(cli.stdout)
        self.assertEqual(cli_doc["verdict"], "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED")
        self.assertIs(cli_doc["ok"], True)
        subprocess.run(
            ["bash", "scripts/build_check_page.sh"],
            cwd=REPO, check=True, timeout=600,
            env={**os.environ, "CARGO_TERM_COLOR": "never"},
        )
        node = r"""
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const root = process.argv[1];
const bundle = fs.readFileSync(process.argv[2], 'utf8');
const head = process.argv[3];
const tree = process.argv[4];
const policy = fs.readFileSync(process.argv[5], 'utf8');
const ctx = { console, TextEncoder, TextDecoder, Uint8Array, WebAssembly, atob };
ctx.globalThis = ctx;
vm.createContext(ctx);
for (const f of ['web/check/generated/qor-verify-wasm.js', 'web/check/check-core.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}
const wasm = Uint8Array.from(Buffer.from(ctx.QOR_WASM_BASE64, 'base64'));
const v = ctx.QorCheck.loadVerifier(wasm);
const empty = ctx.QorCheck.bundleV2Verdict(v, bundle, '', '', '', policy);
const checked = ctx.QorCheck.bundleV2Verdict(v, bundle, '', head, tree, policy);
process.stdout.write(JSON.stringify({ empty, checked, raw: checked.raw }));
"""
        node_proc = subprocess.run(
            ["node", "-e", node, REPO, bundle_path, head, tree, policy_path],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(node_proc.returncode, 0, node_proc.stderr)
        page = json.loads(node_proc.stdout)
        self.assertEqual(page["empty"]["pass"], False)
        self.assertEqual(page["empty"]["code"], "DUAL_PIN_REQUIRED")
        self.assertNotIn("dual pins match", page["empty"].get("explanation", ""))
        wasm_doc = json.loads(page["raw"])
        self.assertEqual(wasm_doc["verdict"], cli_doc["verdict"])
        self.assertEqual(wasm_doc["ok"], cli_doc["ok"])
        self.assertEqual(page["checked"]["verdict"], cli_doc["verdict"])
        self.assertEqual(page["checked"]["pass"], True)


    def test_w2_sc_04_whitespace_scid_is_sod_fail_on_cli_and_wasm(self):
        repo = self._init_base_repo(
            "did:kel:builder", "did:kel:witness",
            "did:kel:reviewer", "did:kel:merge")
        head, tree = self._pin_repo(repo)
        policy_path = self._policy_path(repo)
        bundle_path = os.path.join(self.tmp, "whitespace-scid-bundle.json")
        write_json(bundle_path, make_bundle_v2(
            " ", "did:kel:witness",
            "did:kel:reviewer", "did:kel:merge", head=head, tree=tree))

        # Python verify_pr.py gate
        env = {
            "QOR_BUNDLE": bundle_path,
            "QOR_BUNDLE_CLI": self.cli,
            "QOR_REPO_ROOT": repo,
            "QOR_HEAD_SHA": head,
            "QOR_TREE_SHA256": tree,
        }
        proc = run_verify(env)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FAIL_SOD_VIOLATION", proc.stderr.strip().splitlines()[-1])

        # Native CLI qor_verify_bundle
        cli = subprocess.run(
            [self.cli, "--bundle", bundle_path, "--policy", policy_path,
             "--head-sha", head, "--tree-sha256", tree],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(cli.returncode, 1, cli.stderr)
        cli_doc = json.loads(cli.stdout)
        self.assertEqual(cli_doc["verdict"], "FAIL_SOD_VIOLATION")
        self.assertEqual(cli_doc["detail"], "KEL_ROOT_INVALID")
        self.assertIs(cli_doc["ok"], False)

        # Wasm /check/ bundleV2Verdict
        subprocess.run(
            ["bash", "scripts/build_check_page.sh"],
            cwd=REPO, check=True, timeout=600,
            env={**os.environ, "CARGO_TERM_COLOR": "never"},
        )
        node = r"""
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const root = process.argv[1];
const bundle = fs.readFileSync(process.argv[2], 'utf8');
const head = process.argv[3];
const tree = process.argv[4];
const policy = fs.readFileSync(process.argv[5], 'utf8');
const ctx = { console, TextEncoder, TextDecoder, Uint8Array, WebAssembly, atob };
ctx.globalThis = ctx;
vm.createContext(ctx);
for (const f of ['web/check/generated/qor-verify-wasm.js', 'web/check/check-core.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}
const wasm = Uint8Array.from(Buffer.from(ctx.QOR_WASM_BASE64, 'base64'));
const v = ctx.QorCheck.loadVerifier(wasm);
const checked = ctx.QorCheck.bundleV2Verdict(v, bundle, '', head, tree, policy);
process.stdout.write(JSON.stringify({ checked, raw: checked.raw }));
"""
        node_proc = subprocess.run(
            ["node", "-e", node, REPO, bundle_path, head, tree, policy_path],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(node_proc.returncode, 0, node_proc.stderr)
        page = json.loads(node_proc.stdout)
        self.assertIs(page["checked"]["pass"], False)
        self.assertEqual(page["checked"]["verdict"], "FAIL_SOD_VIOLATION")
        self.assertEqual(page["checked"]["code"], "FAIL_SOD_VIOLATION")
        wasm_doc = json.loads(page["raw"])
        self.assertEqual(wasm_doc["verdict"], "FAIL_SOD_VIOLATION")
        self.assertEqual(wasm_doc["detail"], "KEL_ROOT_INVALID")
        self.assertIs(wasm_doc["ok"], False)


    def test_w4_round2_three_surface_parity_probes(self):
        repo = self._init_base_repo(
            "did:kel:builder", "did:kel:witness",
            "did:kel:reviewer", "did:kel:merge")
        head, tree = self._pin_repo(repo)
        policy_path = self._policy_path(repo)
        with open(policy_path, "r", encoding="utf-8") as fh:
            policy_doc = json.load(fh)

        subprocess.run(
            ["bash", "scripts/build_check_page.sh"],
            cwd=REPO, check=True, timeout=600,
            env={**os.environ, "CARGO_TERM_COLOR": "never"},
        )
        node = r"""
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const root = process.argv[1];
const bundle = fs.readFileSync(process.argv[2], 'utf8');
const head = process.argv[3];
const tree = process.argv[4];
const policy = fs.readFileSync(process.argv[5], 'utf8');
const ctx = { console, TextEncoder, TextDecoder, Uint8Array, WebAssembly, atob };
ctx.globalThis = ctx;
vm.createContext(ctx);
for (const f of ['web/check/generated/qor-verify-wasm.js', 'web/check/check-core.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}
const wasm = Uint8Array.from(Buffer.from(ctx.QOR_WASM_BASE64, 'base64'));
const v = ctx.QorCheck.loadVerifier(wasm);
const checked = ctx.QorCheck.bundleV2Verdict(v, bundle, '', head, tree, policy);
process.stdout.write(JSON.stringify({ checked, raw: checked.raw }));
"""

        cases = [
            (
                "null-taint-binding",
                None,
                head,
                "TAINTED_AUTONOMOUS_ACTION",
                "TAINT_BINDING_INVALID",
            ),
            (
                "head-mismatch-plus-unwitnessed",
                {
                    "modified_files": [{"path": "src/unwitnessed.rs", "blob_sha256": "c" * 64}],
                    "witnessed_taints": [],
                },
                "f" * 40,
                "FAIL_SOD_VIOLATION",
                "HEAD_SHA_MISMATCH",
            ),
            (
                "non-array-declassifications",
                {
                    "modified_files": [],
                    "witnessed_taints": [],
                    "declassifications": "garbage",
                },
                head,
                "TAINTED_AUTONOMOUS_ACTION",
                "TAINT_BINDING_INVALID",
            ),
        ]

        for name, taint_binding, pin_head, exp_verdict, exp_detail in cases:
            with self.subTest(case=name):
                bdoc = make_bundle_v2(
                    "did:kel:builder", "did:kel:witness",
                    "did:kel:reviewer", "did:kel:merge", head=head, tree=tree)
                bdoc["taint_binding"] = taint_binding
                bpath = os.path.join(self.tmp, f"w4-parity-{name}.json")
                write_json(bpath, bdoc)

                # Surface 1: Python verify_pr.sod_gate
                py_verdict, py_detail = verify_pr.sod_gate(bdoc, policy_doc, pin_head, tree)
                self.assertEqual(py_verdict, exp_verdict)
                self.assertEqual(py_detail, exp_detail)

                # Surface 2: Native Rust CLI qor_verify_bundle
                cli = subprocess.run(
                    [self.cli, "--bundle", bpath, "--policy", policy_path,
                     "--head-sha", pin_head, "--tree-sha256", tree],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(cli.returncode, 1, cli.stderr)
                cli_doc = json.loads(cli.stdout)
                self.assertEqual(cli_doc["verdict"], exp_verdict)
                self.assertEqual(cli_doc["detail"], exp_detail)
                self.assertIs(cli_doc["ok"], False)

                # Surface 3: Wasm /check/ QorCheck.bundleV2Verdict
                node_proc = subprocess.run(
                    ["node", "-e", node, REPO, bpath, pin_head, tree, policy_path],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(node_proc.returncode, 0, node_proc.stderr)
                page = json.loads(node_proc.stdout)
                self.assertIs(page["checked"]["pass"], False)
                self.assertEqual(page["checked"]["verdict"], exp_verdict)
                wasm_doc = json.loads(page["raw"])
                self.assertEqual(wasm_doc["verdict"], exp_verdict)
                self.assertEqual(wasm_doc["detail"], exp_detail)
                self.assertIs(wasm_doc["ok"], False)



    def test_w5_sc02_ci_gate_mutation_self_check(self):
        """Wave W5 (W5-SC-02): inject 6 synthetic faults into a valid qor.bundle.v2
        and assert 100% mutation kill rate (6/6) across BOTH actions/verify-action
        (verify_pr.py) and offline /check/ Wasm (QorCheck.bundleV2Verdict).
        """
        import copy
        import hashlib

        repo = self._init_base_repo(
            "did:kel:builder", "did:kel:witness",
            "did:kel:reviewer", "did:kel:merge")
        head, tree = self._pin_repo(repo)
        policy_path = self._policy_path(repo)

        subprocess.run(
            ["bash", "scripts/build_check_page.sh"],
            cwd=REPO, check=True, timeout=600,
            env={**os.environ, "CARGO_TERM_COLOR": "never"},
        )

        # Build a valid qor.bundle.v2 carrying all 6 invariant bindings:
        # dual pin, KEL roots, session, taint_binding, mcp_tools,
        # outbox_envelopes, and a 2-hop attenuated mandate_chain.
        root_mandate = {
            "schema": "qor.mandate.v1",
            "mandate_id": "m-root-w5",
            "issuer_did": "did:kel:merge",
            "audience_agent_did": "did:kel:builder",
            "issued_at_unix_s": 1700000000,
            "expires_at_unix_s": 1800000000,
            "capabilities": {
                "fs_write_globs": ["crates/**"],
                "fs_deny_globs": [],
                "allow_delete": False,
                "max_hop_depth": 2,
                "max_usd_cents": 0,
            },
        }
        root_canon = json.dumps(root_mandate, separators=(",", ":"), sort_keys=True).encode("utf-8")
        root_sha = hashlib.sha256(root_canon).hexdigest()
        child_mandate = {
            "schema": "qor.mandate.v1",
            "mandate_id": "m-child-w5",
            "issuer_did": "did:kel:merge",
            "audience_agent_did": "did:kel:builder",
            "issued_at_unix_s": 1700000000,
            "expires_at_unix_s": 1790000000,
            "parent_mandate_sha256": root_sha,
            "capabilities": {
                "fs_write_globs": ["crates/qor-verify-core/**"],
                "fs_deny_globs": [],
                "allow_delete": False,
                "max_hop_depth": 1,
                "max_usd_cents": 0,
            },
        }

        tool_sha = "1" * 64
        blob_sha = "2" * 64
        prod_root = "3" * 64
        kel_ev_sha = "4" * 64
        pae_0 = "5" * 64
        pae_1 = "6" * 64

        base_bundle = make_bundle_v2(
            "did:kel:builder", "did:kel:witness",
            "did:kel:reviewer", "did:kel:merge", head=head, tree=tree)
        base_bundle["taint_binding"] = {
            "modified_files": [
                {"path": "crates/qor-verify-core/src/lib.rs", "blob_sha256": blob_sha},
            ],
            "witnessed_taints": [
                {
                    "path": "crates/qor-verify-core/src/lib.rs",
                    "blob_sha256": blob_sha,
                    "taint_tier": "USER_DIRECT",
                    "products_root": prod_root,
                },
            ],
        }
        base_bundle["mcp_tools"] = {
            "pinned": [{"name": "read_file", "tool_def_sha256": tool_sha}],
            "observed": [{"name": "read_file", "tool_def_sha256": tool_sha}],
        }
        base_bundle["outbox_envelopes"] = [
            {
                "seat": "builder-seat",
                "host_epoch": 1,
                "epoch_hop_seq": 0,
                "kel_seq": 0,
                "kel_event_sha256": kel_ev_sha,
                "prev_pae_sha256": "0" * 64,
                "tree_sha256": tree,
                "pae_sha256": pae_0,
            },
            {
                "seat": "builder-seat",
                "host_epoch": 1,
                "epoch_hop_seq": 1,
                "kel_seq": 0,
                "kel_event_sha256": kel_ev_sha,
                "prev_pae_sha256": pae_0,
                "tree_sha256": tree,
                "pae_sha256": pae_1,
            },
        ]
        base_bundle["mandate_chain"] = [root_mandate, child_mandate]

        node_script = r"""
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const root = process.argv[1];
const bundle = fs.readFileSync(process.argv[2], 'utf8');
const head = process.argv[3];
const tree = process.argv[4];
const policy = fs.readFileSync(process.argv[5], 'utf8');
const ctx = { console, TextEncoder, TextDecoder, Uint8Array, WebAssembly, atob };
ctx.globalThis = ctx;
vm.createContext(ctx);
for (const f of ['web/check/generated/qor-verify-wasm.js', 'web/check/check-core.js']) {
  vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f });
}
const wasm = Uint8Array.from(Buffer.from(ctx.QOR_WASM_BASE64, 'base64'));
const v = ctx.QorCheck.loadVerifier(wasm);
const checked = ctx.QorCheck.bundleV2Verdict(v, bundle, '', head, tree, policy);
process.stdout.write(JSON.stringify({ checked, raw: checked.raw }));
"""

        def run_both_surfaces(tag, bdoc):
            bpath = os.path.join(self.tmp, f"w5-mut-{tag}.json")
            write_json(bpath, bdoc)
            out_file = os.path.join(self.tmp, f"w5-out-{tag}.txt")
            sum_file = os.path.join(self.tmp, f"w5-sum-{tag}.md")
            env = {
                **os.environ,
                "QOR_BUNDLE": bpath,
                "QOR_BUNDLE_CLI": self.cli,
                "QOR_REPO_ROOT": repo,
                "QOR_HEAD_SHA": head,
                "QOR_TREE_SHA256": tree,
                "GITHUB_OUTPUT": out_file,
                "GITHUB_STEP_SUMMARY": sum_file,
            }
            act = subprocess.run(
                [sys.executable, os.path.join(HERE, "verify_pr.py")],
                env=env, capture_output=True, text=True, timeout=60)
            act_verdict = ""
            if os.path.isfile(out_file):
                with open(out_file, "r", encoding="utf-8") as fh:
                    for line in fh:
                        if line.startswith("verdict="):
                            act_verdict = line.split("=", 1)[1].strip()

            wasm_proc = subprocess.run(
                ["node", "-e", node_script, REPO, bpath, head, tree, policy_path],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(wasm_proc.returncode, 0, wasm_proc.stderr)
            page = json.loads(wasm_proc.stdout)
            wasm_doc = json.loads(page["raw"])
            return act.returncode, act_verdict, page["checked"]["pass"], wasm_doc["verdict"], wasm_doc["detail"]

        # Positive control: unmutated bundle must pass on both surfaces.
        rc, act_v, w_pass, w_v, w_d = run_both_surfaces("baseline", base_bundle)
        self.assertEqual(rc, 0, f"baseline failed: act_v={act_v} w_v={w_v} w_d={w_d}")
        self.assertEqual(act_v, "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED")
        self.assertIs(w_pass, True)
        self.assertEqual(w_v, "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED")

        # 6 synthetic faults (1 per invariant).
        def mut_flip_tree(d):
            flipped = ("0" if tree[0] != "0" else "1") + tree[1:]
            d["tree_sha256"] = flipped

        def mut_drop_fanotify(d):
            d["taint_binding"]["witnessed_taints"] = []

        def mut_mcp_tool_def(d):
            d["mcp_tools"]["observed"][0]["tool_def_sha256"] = "9" * 64

        def mut_kel_collision(d):
            d["kel_logs"]["REVIEWER"] = copy.deepcopy(d["kel_logs"]["BUILDER"])

        def mut_split_view_outbox(d):
            d["outbox_envelopes"].append({
                "seat": "builder-seat",
                "host_epoch": 1,
                "epoch_hop_seq": 1,
                "kel_seq": 0,
                "kel_event_sha256": kel_ev_sha,
                "prev_pae_sha256": pae_0,
                "tree_sha256": "a" * 64,
                "pae_sha256": "b" * 64,
            })

        def mut_widen_mandate(d):
            d["mandate_chain"][1]["capabilities"]["fs_write_globs"] = ["**"]

        mutations = [
            ("flipped_tree_sha256", mut_flip_tree, "FAIL_SOD_VIOLATION", "TREE_SHA256_MISMATCH"),
            ("dropped_fanotify_write", mut_drop_fanotify, "TAINTED_AUTONOMOUS_ACTION", "UNWITNESSED_FILE_QUARANTINED"),
            ("mutated_mcp_tool_def", mut_mcp_tool_def, "FAIL_MCP_TOOL_RUGPULL", "MCP_TOOL_DEF_MUTATED"),
            ("builder_reviewer_kel_collision", mut_kel_collision, "FAIL_SOD_VIOLATION", "KEL_ROOT_COLLISION"),
            ("split_view_outbox_envelope", mut_split_view_outbox, "FAIL_ROLLBACK_DETECTED", "OUTBOX_SPLIT_VIEW_DETECTED"),
            ("widened_mandate_glob", mut_widen_mandate, "MANDATE_VIOLATION_ABORTED", "MANDATE_CHAIN_VIOLATION"),
        ]

        killed = 0
        for name, mutate, exp_verdict, exp_detail in mutations:
            with self.subTest(mutation=name):
                mutated = copy.deepcopy(base_bundle)
                mutate(mutated)
                m_rc, m_act_v, m_w_pass, m_w_v, m_w_detail = run_both_surfaces(name, mutated)
                self.assertNotEqual(m_rc, 0, f"verify_pr failed to kill {name}")
                self.assertEqual(m_act_v, exp_verdict, f"verify_pr verdict mismatch on {name}")
                self.assertIs(m_w_pass, False, f"/check/ Wasm failed to kill {name}")
                self.assertEqual(m_w_v, exp_verdict, f"/check/ Wasm verdict mismatch on {name}")
                self.assertEqual(m_w_detail, exp_detail, f"/check/ Wasm detail mismatch on {name}")
                killed += 1
        self.assertEqual(killed, 6)


import verify_pr  # noqa: E402


class TestWaveW4TaintBinding(unittest.TestCase):
    def _base_bundle(self, taint_binding):
        return {
            "schema": "qor.bundle.v2",
            "head_sha": "a" * 40,
            "tree_sha256": "b" * 64,
            "kel_logs": {
                "BUILDER": [{"schema": "qorhub.kel.v2", "scid": "did:kel:builder"}],
                "WITNESS": [{"schema": "qorhub.kel.v2", "scid": "did:kel:witness"}],
                "REVIEWER": [{"schema": "qorhub.kel.v2", "scid": "did:kel:reviewer"}],
                "MERGE_AUTHORITY": [{"schema": "qorhub.kel.v2", "scid": "did:kel:merge"}],
            },
            "taint_binding": taint_binding,
        }

    def _base_policy(self):
        return {
            "schema": "qor.sod_policy.v1",
            "required_roles": ["BUILDER", "WITNESS", "REVIEWER", "MERGE_AUTHORITY"],
            "seats": [
                {"role": "BUILDER", "root_controllers": [{"kind": "KERI_KEL", "id": "did:kel:builder"}]},
                {"role": "WITNESS", "root_controllers": [{"kind": "KERI_KEL", "id": "did:kel:witness"}]},
                {"role": "REVIEWER", "root_controllers": [{"kind": "KERI_KEL", "id": "did:kel:reviewer"}]},
                {"role": "MERGE_AUTHORITY", "root_controllers": [{"kind": "KERI_KEL", "id": "did:kel:merge"}]},
            ],
        }

    def _make_declass_b64(
        self,
        role,
        path,
        blob,
        prod,
        approver_did="did:kel:merge",
        from_tier="UNTRUSTED_EXTERNAL",
    ):
        import base64 as _b64
        payload = json.dumps({
            "schema": "qor.declassification.v1",
            "role": role,
            "approver_did": approver_did,
            "path": path,
            "blob_sha256": blob,
            "products_root": prod,
            "from_tier": from_tier,
            "to_tier": "USER_DIRECT",
            "reason": "reviewed",
        }).encode("utf-8")
        env = json.dumps({
            "envelopeVersion": "qor.dsse.v2",
            "payloadEncoding": "base64url",
            "payloadType": "application/vnd.qorhub.declassification.v1+json",
            "payload": _b64.urlsafe_b64encode(payload).decode("ascii").rstrip("="),
            "signatures": [{"alg": "ed25519-strict", "keyid": "qorkey:sha256:" + "0" * 64, "sig": "AAAA"}],
        }).encode("utf-8")
        return _b64.urlsafe_b64encode(env).decode("ascii").rstrip("=")

    def test_w4_unwitnessed_file_quarantined(self):
        bundle = self._base_bundle({
            "modified_files": [{"path": "src/unwitnessed.rs", "blob_sha256": "c" * 64}],
            "witnessed_taints": [],
        })
        verdict, detail = verify_pr.sod_gate(bundle, self._base_policy(), "a" * 40, "b" * 64)
        self.assertEqual(verdict, "TAINTED_AUTONOMOUS_ACTION")
        self.assertEqual(detail, "UNWITNESSED_FILE_QUARANTINED")

    def test_w4_tainted_write_requires_merge_authority(self):
        bundle = self._base_bundle({
            "modified_files": [{"path": "src/derived.rs", "blob_sha256": "c" * 64}],
            "witnessed_taints": [{
                "path": "src/derived.rs",
                "blob_sha256": "c" * 64,
                "taint_tier": "UNTRUSTED_EXTERNAL",
                "products_root": "d" * 64,
            }],
        })
        verdict, detail = verify_pr.sod_gate(bundle, self._base_policy(), "a" * 40, "b" * 64)
        self.assertEqual(verdict, "TAINTED_AUTONOMOUS_ACTION")
        self.assertEqual(detail, "TAINTED_WRITE_REQUIRES_MERGE_AUTHORITY")

    def test_w4_merge_authority_declassification_passes_sod_gate(self):
        declass = self._make_declass_b64("MERGE_AUTHORITY", "src/derived.rs", "c" * 64, "d" * 64)
        bundle = self._base_bundle({
            "modified_files": [{"path": "src/derived.rs", "blob_sha256": "c" * 64}],
            "witnessed_taints": [{
                "path": "src/derived.rs",
                "blob_sha256": "c" * 64,
                "taint_tier": "UNTRUSTED_EXTERNAL",
                "products_root": "d" * 64,
            }],
            "declassifications": [declass],
        })
        verdict, detail = verify_pr.sod_gate(bundle, self._base_policy(), "a" * 40, "b" * 64)
        self.assertIsNone(verdict)
        self.assertEqual(detail, "SOD_OK")

    def test_w4_null_taint_binding_and_non_array_declassifications_fail_closed(self):
        v1, d1 = verify_pr.sod_gate(self._base_bundle(None), self._base_policy(), "a" * 40, "b" * 64)
        self.assertEqual(v1, "TAINTED_AUTONOMOUS_ACTION")
        self.assertEqual(d1, "TAINT_BINDING_INVALID")

        v2, d2 = verify_pr.sod_gate(
            self._base_bundle({
                "modified_files": [],
                "witnessed_taints": [],
                "declassifications": "garbage",
            }),
            self._base_policy(),
            "a" * 40,
            "b" * 64,
        )
        self.assertEqual(v2, "TAINTED_AUTONOMOUS_ACTION")
        self.assertEqual(d2, "TAINT_BINDING_INVALID")

    def test_w4_declassification_binds_approver_did_and_from_tier(self):
        bad_did = self._make_declass_b64(
            "MERGE_AUTHORITY", "src/derived.rs", "c" * 64, "d" * 64,
            approver_did="did:kel:other",
        )
        v1, d1 = verify_pr.sod_gate(
            self._base_bundle({
                "modified_files": [{"path": "src/derived.rs", "blob_sha256": "c" * 64}],
                "witnessed_taints": [{
                    "path": "src/derived.rs",
                    "blob_sha256": "c" * 64,
                    "taint_tier": "UNTRUSTED_EXTERNAL",
                    "products_root": "d" * 64,
                }],
                "declassifications": [bad_did],
            }),
            self._base_policy(),
            "a" * 40,
            "b" * 64,
        )
        self.assertEqual(v1, "TAINTED_AUTONOMOUS_ACTION")
        self.assertEqual(d1, "TAINTED_WRITE_REQUIRES_MERGE_AUTHORITY")

        bad_from = self._make_declass_b64(
            "MERGE_AUTHORITY", "src/derived.rs", "c" * 64, "d" * 64,
            from_tier="UNTRUSTED_EXTERNAL",
        )
        v2, d2 = verify_pr.sod_gate(
            self._base_bundle({
                "modified_files": [{"path": "src/derived.rs", "blob_sha256": "c" * 64}],
                "witnessed_taints": [{
                    "path": "src/derived.rs",
                    "blob_sha256": "c" * 64,
                    "taint_tier": "QUARANTINED_CONFLICT",
                    "products_root": "d" * 64,
                }],
                "declassifications": [bad_from],
            }),
            self._base_policy(),
            "a" * 40,
            "b" * 64,
        )
        self.assertEqual(v2, "TAINTED_AUTONOMOUS_ACTION")
        self.assertEqual(d2, "TAINTED_WRITE_REQUIRES_MERGE_AUTHORITY")


if __name__ == "__main__":
    unittest.main()
