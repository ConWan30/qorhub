"""Offline unittest suite for python/qorhub/forge (T-0008 Option A Git gatekeeper overlay)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_REPO_ROOT = Path(__file__).resolve().parents[4]
_PYTHON_DIR = _REPO_ROOT / "python"
for _p in (
    _PYTHON_DIR,
    _REPO_ROOT / "ideas" / "agent-hub-contract",
    _REPO_ROOT / "ideas" / "agent-hub-writer",
    _REPO_ROOT / "ideas" / "agent-hub-checker",
):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from qorhub.forge import (  # noqa: E402
    COMMIT_SHA_MISMATCH,
    GIT_ERROR,
    LOG_REPLAY_REJECTED,
    OWNER_APPROVAL_REQUIRED,
    POLICY_INVALID,
    REF_DELETE_FORBIDDEN,
    REF_LEDGER,
    REF_LESSONS,
    REF_NON_FAST_FORWARD,
    REF_POLICY,
    REVIEWER_APPROVAL_REQUIRED,
    ROLE_KEY_MISMATCH,
    SIGNATURE_INVALID,
    UPSTREAM_PUSH_FAILED,
    ZERO_OID,
    ForgeError,
    build_signed_policy,
    check_ref_updates,
    init_bare_gatekeeper,
    load_and_verify_policy,
    promote,
)
from qorhub.forge.__main__ import _read_hex_key_arg, main as forge_cli  # noqa: E402
from qorhub.forge.constants import (  # noqa: E402
    LESSON_DOMAIN,
    LESSON_SCHEMA,
    OID_RE,
    OWNER_PROMOTE_DOMAIN,
    OWNER_PROMOTE_SCHEMA,
    RECEIPT_DOMAIN,
    RECEIPT_SCHEMA,
    REVIEW_DOMAIN,
    REVIEW_SCHEMA,
    TASK_SNAPSHOT_DOMAIN,
    TASK_SNAPSHOT_SCHEMA,
)
from qorhub.forge.crypto import generate_keypair, jcs_dumps_bytes, sha256_hex  # noqa: E402
from qorhub.forge.gate import sign_role_record  # noqa: E402
from qorhub.forge.git_ops import commit_files_to_ref, init_bare_repo, resolve_ref, run_git  # noqa: E402
from qorhub_contract.constants import BYTE_RULE_ID, CONTRACT_PIN_SCHEMA, CONTRACT_SCHEMA, HOP_SCHEMA, KEY_ID_FORMAT, LOG_SCHEMA_V06  # noqa: E402
from qorhub_contract.vectors import load_pin_digest  # noqa: E402
from qorhub_write.writer import ConfirmPinError, append_entry  # noqa: E402

_PINNED_VD = load_pin_digest()

_TEST_AUTHOR_ENV = {
    "GIT_AUTHOR_NAME": "ConWan30",
    "GIT_AUTHOR_EMAIL": "218774523+ConWan30@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "ConWan30",
    "GIT_COMMITTER_EMAIL": "218774523+ConWan30@users.noreply.github.com",
    "GIT_AUTHOR_DATE": "2026-12-11T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-12-11T00:00:00Z",
}


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_key_provider(role_seeds: dict[str, str]):
    """Real KeyProvider adapter for qorhub_write.append_entry."""
    privs = {r: Ed25519PrivateKey.from_private_bytes(bytes.fromhex(h)) for r, h in role_seeds.items()}

    class _Provider:
        def key_id(self, role: str) -> str:
            pub = privs[role].public_key().public_bytes_raw()
            return f"ed25519:{pub.hex()}"

        def sign(self, role: str, message_bytes: bytes) -> bytes:
            return privs[role].sign(message_bytes)

    return _Provider()


def _sign_webauthn_assertion(owner_priv_hex: str, fields: dict) -> dict:
    owner_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(owner_priv_hex))
    owner_pub = owner_priv.public_key().public_bytes_raw()
    fd = sha256_hex(jcs_dumps_bytes(fields))
    auth_data = hashlib.sha256(b"forge.example").digest() + b"\x05" + (1).to_bytes(4, "big")
    client_data_json = jcs_dumps_bytes(
        {
            "type": "webauthn.get",
            "challenge": _b64u(bytes.fromhex(fd)),
            "origin": "https://forge.example",
        }
    )
    sig = owner_priv.sign(auth_data + hashlib.sha256(client_data_json).digest())
    return {
        "credential_id": "OWNER-CRED-FORGE",
        "alg": -8,
        "authenticator_data": _b64u(auth_data),
        "client_data_json": _b64u(client_data_json),
        "signature": _b64u(sig),
        "pubkey_b64u": _b64u(owner_pub),
    }


def _build_v06_log(
    tmp_dir: Path,
    *,
    commit_sha: str,
    roles: dict[str, str],
    seeds: dict[str, str],
    verdict: str = "ACCEPT",
    exit_code: int = 0,
) -> tuple[Path, dict[str, dict]]:
    """Build a real valid qorhub.log.v0.6 file via qorhub_write.writer.append_entry."""
    contracts_map = {
        "qorhub-forge-sample": {
            "schema": CONTRACT_SCHEMA,
            "package": "qorhub-forge-sample",
            "tree_sha": "1" * 40,
            "consumes": [],
            "emits": ["qorhub.forge.receipt.v0"],
            "byte_rule": BYTE_RULE_ID,
            "key_id_format": KEY_ID_FORMAT,
            "verdict_map": {"0": "ACCEPT", "10": "HOLD", "20": "REJECT"},
            "env_needs": ["clean_tree"],
            "vectors_digest": _PINNED_VD,
        }
    }
    log_path = tmp_dir / "v06.jsonl"
    owner_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seeds["owner"]))
    owner_pub_b64u = _b64u(owner_priv.public_key().public_bytes_raw())

    writer_seeds = {
        "BROKER": seeds["gatekeeper"],
        "BUILDER": seeds["builder"],
    }
    kp = _make_key_provider(writer_seeds)

    trust_root_body = {
        "rules_version": "roles.v0.4",
        "roles": [
            {"role": "BROKER", "class": "BROKER", "key_id": roles["gatekeeper"], "vendor": "FORGE"},
            {"role": "BUILDER", "class": "BUILDER", "key_id": roles["builder"], "vendor": "FORGE"},
        ],
        "owner_rp_id": "forge.example",
        "owner_origin": "https://forge.example",
        "owner_credentials": [
            {"credential_id": "OWNER-CRED-FORGE", "alg": -8, "public_key": owner_pub_b64u}
        ],
    }
    init_kwargs = dict(
        role="BROKER",
        entry_type="trust_root",
        task_id="T-FORGE-LOG",
        body=trust_root_body,
        key_provider=kp,
        ts_ms=1796980000100,
        idempotency_key="a" * 64,
        schema_version=LOG_SCHEMA_V06,
    )
    try:
        r0 = append_entry(log_path, **init_kwargs)
    except ConfirmPinError as exc:
        r0 = append_entry(log_path, confirm_pin=exc.candidate_pin, **init_kwargs)
    pin = r0["pin"]
    h0 = r0["head"]

    c_obj = contracts_map["qorhub-forge-sample"]
    c_sha = sha256_hex(jcs_dumps_bytes(c_obj))
    fields = {
        "schema": CONTRACT_PIN_SCHEMA,
        "trust_root_sha256": pin,
        "commit_head": commit_sha,
        "nonce": "12345678" * 4,
        "valid_until_ms": 1796999999000,
        "contracts": [
            {
                "package": "qorhub-forge-sample",
                "contract_sha256": c_sha,
                "tree_sha": c_obj["tree_sha"],
                "vectors_digest": _PINNED_VD,
                "roles": [{"role": "BUILDER", "class": "BUILDER", "key_id": roles["builder"]}],
            }
        ],
    }
    wa = _sign_webauthn_assertion(seeds["owner"], fields)
    pin_body = {
        "fields_digest": sha256_hex(jcs_dumps_bytes(fields)),
        "fields": fields,
        "webauthn": {k: wa[k] for k in ("credential_id", "alg", "authenticator_data", "client_data_json", "signature")},
    }
    r1 = append_entry(
        log_path,
        role="BROKER",
        entry_type="contract_pin",
        task_id="T-FORGE-LOG",
        body=pin_body,
        key_provider=kp,
        ts_ms=1796980000200,
        idempotency_key="b" * 64,
        require_head=h0,
        trust_root_pin=pin,
        schema_version=LOG_SCHEMA_V06,
        contracts=contracts_map,
    )
    h1 = r1["head"]

    hop_body = {
        "schema": HOP_SCHEMA,
        "package": "qorhub-forge-sample",
        "contract_sha256": c_sha,
        "input_head": h1,
        "commit_head": commit_sha,
        "consumed_schema": None,
        "emitted_schema": "qorhub.forge.receipt.v0",
        "byte_rule": BYTE_RULE_ID,
        "key_id_format": KEY_ID_FORMAT,
        "output_digest": "c" * 64,
        "exit_code": exit_code,
        "verdict": verdict,
        "vectors_digest": _PINNED_VD,
    }
    append_entry(
        log_path,
        role="BUILDER",
        entry_type="hop",
        task_id="T-FORGE-LOG",
        body=hop_body,
        key_provider=kp,
        ts_ms=1796980000300,
        idempotency_key="c" * 64,
        require_head=h1,
        trust_root_pin=pin,
        schema_version=LOG_SCHEMA_V06,
        contracts=contracts_map,
    )
    return log_path, contracts_map


class TestForgeOverlay(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

        self.seeds = {}
        self.roles = {}
        for role in ("builder", "reviewer", "gatekeeper", "owner"):
            priv_hex, kid = generate_keypair()
            self.seeds[role] = priv_hex
            self.roles[role] = kid

        self.upstream = init_bare_repo(self.tmp / "upstream.git")
        self.gatekeeper = init_bare_gatekeeper(
            self.tmp / "gatekeeper.git",
            roles=self.roles,
            owner_priv_hex=self.seeds["owner"],
        )

        # Create work repo cloned from empty gatekeeper with an initial commit and a builder commit
        self.work = self.tmp / "work.git"
        cp_clone = run_git(None, ["clone", "--", str(self.gatekeeper), str(self.work)])
        self.assertEqual(cp_clone.returncode, 0, cp_clone.stderr)
        run_git(self.work, ["config", "core.autocrlf", "false"])
        run_git(self.work, ["config", "user.name", "ConWan30"])
        run_git(self.work, ["config", "user.email", "218774523+ConWan30@users.noreply.github.com"])

        (self.work / "README.md").write_text("# forge fixture\n", encoding="utf-8", newline="\n")
        run_git(self.work, ["add", "--", "README.md"])
        run_git(self.work, ["commit", "-m", "initial work commit"])
        cp_push = run_git(self.work, ["push", "--", "origin", "HEAD:refs/heads/main"])
        self.assertEqual(cp_push.returncode, 0, cp_push.stderr)
        self.commit_sha = resolve_ref(self.gatekeeper, "refs/heads/main")
        self.assertIsNotNone(self.commit_sha)

    def _commit_tree_from_commit(
        self,
        source_oid: str,
        message: str,
        *,
        parent_oid: str | None = None,
    ) -> str:
        """Create a commit in self.gatekeeper using the tree of source_oid and explicit author env."""
        cp_tree = run_git(self.gatekeeper, ["rev-parse", f"{source_oid}^{{tree}}"])
        self.assertEqual(cp_tree.returncode, 0, cp_tree.stderr.decode("utf-8", errors="replace"))
        tree_oid = cp_tree.stdout.decode("ascii").strip()
        self.assertRegex(tree_oid, OID_RE)

        args = ["commit-tree", tree_oid]
        if parent_oid is not None:
            args.extend(["-p", parent_oid])
        args.extend(["-m", message])

        cp_commit = run_git(self.gatekeeper, args, env=_TEST_AUTHOR_ENV)
        self.assertEqual(cp_commit.returncode, 0, cp_commit.stderr.decode("utf-8", errors="replace"))
        commit_oid = cp_commit.stdout.decode("ascii").strip()
        self.assertRegex(commit_oid, OID_RE)
        return commit_oid

    def _make_review_and_owner_approvals(
        self,
        commit_sha: str,
        log_bytes: bytes | None = None,
        branch_ref: str = "refs/heads/main",
    ) -> tuple[bytes, bytes]:
        log_digest = sha256_hex(log_bytes) if log_bytes is not None else "0" * 64
        rev = sign_role_record(
            {
                "schema": REVIEW_SCHEMA,
                "commit_sha": commit_sha,
                "target_ref": branch_ref,
                "log_sha256": log_digest,
                "verdict": "ACCEPT",
                "ts_ms": 1796980000400,
            },
            role="reviewer",
            domain=REVIEW_DOMAIN,
            priv_hex=self.seeds["reviewer"],
        )
        own = sign_role_record(
            {
                "schema": OWNER_PROMOTE_SCHEMA,
                "commit_sha": commit_sha,
                "target_ref": branch_ref,
                "log_sha256": log_digest,
                "action": "PROMOTE",
                "ts_ms": 1796980000500,
            },
            role="owner",
            domain=OWNER_PROMOTE_DOMAIN,
            priv_hex=self.seeds["owner"],
        )
        return rev, own

    def test_01_non_fast_forward_update_to_refs_qorhub_ledger_rejected(self) -> None:
        receipt_1 = sign_role_record(
            {"schema": "qorhub.forge.receipt.v0", "seq": 1},
            role="gatekeeper",
            domain="qorhub.forge.receipt.v0",
            priv_hex=self.seeds["gatekeeper"],
        )
        oid_1 = commit_files_to_ref(self.gatekeeper, REF_LEDGER, {"receipt.json": receipt_1}, "ledger 1")
        oid_2 = commit_files_to_ref(self.gatekeeper, REF_LEDGER, {"receipt.json": receipt_1}, "ledger 2")

        # Create an orphan commit that is not a descendant of oid_2 and attempt non-FF overwrite
        orphan = self._commit_tree_from_commit(oid_2, "orphan")

        with self.assertRaises(ForgeError) as ctx:
            check_ref_updates(self.gatekeeper, [(oid_2, orphan, REF_LEDGER)])
        self.assertEqual(ctx.exception.code, REF_NON_FAST_FORWARD)
        self.assertEqual(resolve_ref(self.gatekeeper, REF_LEDGER), oid_2)

        import io
        stdin_line = f"{oid_2} {orphan} {REF_LEDGER}\n"
        buf = io.BytesIO()
        old_stdin, old_stderr = sys.stdin, sys.stderr
        try:
            sys.stdin = io.StringIO(stdin_line)
            sys.stderr = type("_Buf", (), {"buffer": buf})()
            rc = forge_cli(["pre-receive", "--repo", str(self.gatekeeper)])
        finally:
            sys.stdin = old_stdin
            sys.stderr = old_stderr
        err_doc = json.loads(buf.getvalue().decode("utf-8"))
        self.assertEqual(rc, 1)
        self.assertEqual(err_doc["code"], REF_NON_FAST_FORWARD)
        self.assertEqual(resolve_ref(self.gatekeeper, REF_LEDGER), oid_2)

    def test_02_delete_ref_under_refs_qorhub_forbidden(self) -> None:
        lesson_oid = commit_files_to_ref(self.gatekeeper, REF_LESSONS, {"lesson.json": b"{}\n"}, "lesson 1")
        for target_ref, old_oid in ((REF_POLICY, resolve_ref(self.gatekeeper, REF_POLICY)), (REF_LESSONS, lesson_oid)):
            with self.assertRaises(ForgeError) as ctx:
                check_ref_updates(self.gatekeeper, [(old_oid, ZERO_OID, target_ref)])
            self.assertEqual(ctx.exception.code, REF_DELETE_FORBIDDEN)
            self.assertEqual(resolve_ref(self.gatekeeper, target_ref), old_oid)

    def test_03_builder_cannot_sign_reviewer_verdict_or_policy_update(self) -> None:
        log_path, contracts_map = _build_v06_log(
            self.tmp, commit_sha=self.commit_sha, roles=self.roles, seeds=self.seeds
        )
        _, own = self._make_review_and_owner_approvals(self.commit_sha)
        bad_rev_signed_by_builder = sign_role_record(
            {"schema": REVIEW_SCHEMA, "commit_sha": self.commit_sha, "verdict": "ACCEPT"},
            role="reviewer",
            domain=REVIEW_DOMAIN,
            priv_hex=self.seeds["builder"],
        )
        with self.assertRaises(ForgeError) as ctx:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=log_path.read_bytes(),
                reviewer_approval_bytes=bad_rev_signed_by_builder,
                owner_approval_bytes=own,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx.exception.code, ROLE_KEY_MISMATCH)
        self.assertIsNone(resolve_ref(self.upstream, "refs/heads/main"))

        # Builder attempting to sign a refs/qorhub/policy update is also rejected with ROLE_KEY_MISMATCH
        old_pol = resolve_ref(self.gatekeeper, REF_POLICY)
        with self.assertRaises(ForgeError) as pol_ctx:
            build_signed_policy(self.roles, self.seeds["builder"])
        self.assertEqual(pol_ctx.exception.code, ROLE_KEY_MISMATCH)
        fake_pol_bytes = jcs_dumps_bytes(
            {"payload": {"schema": "qorhub.forge.policy.v0", "created_ms": 1, "roles": self.roles}, "role": "builder", "key_id": self.roles["builder"], "sig": "0" * 128}
        )
        bad_pol_oid = commit_files_to_ref(self.gatekeeper, "refs/heads/tmp-pol", {"policy.json": fake_pol_bytes}, "bad pol")
        # Construct fast-forward update on REF_POLICY pointing to bad commit
        cp_bad = self._commit_tree_from_commit(bad_pol_oid, "bad pol", parent_oid=old_pol)
        with self.assertRaises(ForgeError) as pol_gate_ctx:
            check_ref_updates(self.gatekeeper, [(old_pol, cp_bad, REF_POLICY)])
        self.assertEqual(pol_gate_ctx.exception.code, ROLE_KEY_MISMATCH)

    def test_04_reviewer_cannot_sign_builder_task_or_owner_promotion(self) -> None:
        log_path, contracts_map = _build_v06_log(
            self.tmp, commit_sha=self.commit_sha, roles=self.roles, seeds=self.seeds
        )
        rev, _ = self._make_review_and_owner_approvals(self.commit_sha, log_path.read_bytes())
        bad_own_signed_by_reviewer = sign_role_record(
            {"schema": OWNER_PROMOTE_SCHEMA, "commit_sha": self.commit_sha, "action": "PROMOTE"},
            role="owner",
            domain=OWNER_PROMOTE_DOMAIN,
            priv_hex=self.seeds["reviewer"],
        )
        with self.assertRaises(ForgeError) as ctx:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=log_path.read_bytes(),
                reviewer_approval_bytes=rev,
                owner_approval_bytes=bad_own_signed_by_reviewer,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx.exception.code, ROLE_KEY_MISMATCH)
        self.assertIsNone(resolve_ref(self.upstream, "refs/heads/main"))

        # Reviewer attempting to sign a builder task snapshot is also rejected with ROLE_KEY_MISMATCH
        bad_snap = sign_role_record(
            {"schema": "qorhub.forge.task_snapshot.v0", "task_id": "T-1"},
            role="builder",
            domain="qorhub.forge.task_snapshot.v0",
            priv_hex=self.seeds["reviewer"],
        )
        snap_oid = commit_files_to_ref(self.gatekeeper, "refs/heads/tmp-snap", {"snapshot.json": bad_snap}, "bad snap")
        with self.assertRaises(ForgeError) as task_ctx:
            check_ref_updates(self.gatekeeper, [(ZERO_OID, snap_oid, "refs/qorhub/tasks/T-1")])
        self.assertEqual(task_ctx.exception.code, ROLE_KEY_MISMATCH)

    def test_05_non_accept_or_tampered_v06_log_rejected_on_promote(self) -> None:
        # Build real non-ACCEPT v0.6 log via real qorhub_write (hop verdict=HOLD, exit=10)
        hold_dir = self.tmp / "hold_log"
        hold_dir.mkdir()
        hold_log_path, contracts_map = _build_v06_log(
            hold_dir, commit_sha=self.commit_sha, roles=self.roles, seeds=self.seeds, verdict="HOLD", exit_code=10
        )
        rev, own = self._make_review_and_owner_approvals(self.commit_sha, hold_log_path.read_bytes())
        with self.assertRaises(ForgeError) as ctx:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=hold_log_path.read_bytes(),
                reviewer_approval_bytes=rev,
                owner_approval_bytes=own,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx.exception.code, LOG_REPLAY_REJECTED)
        self.assertIsNone(resolve_ref(self.upstream, "refs/heads/main"))
        self.assertIsNone(resolve_ref(self.gatekeeper, REF_LEDGER))

        # Log with untrusted builder key not in policy -> ROLE_KEY_MISMATCH
        evil_priv, evil_kid = generate_keypair()
        evil_dir = self.tmp / "evil_log"
        evil_dir.mkdir()
        evil_roles = dict(self.roles, builder=evil_kid)
        evil_seeds = dict(self.seeds, builder=evil_priv)
        evil_log_path, _ = _build_v06_log(evil_dir, commit_sha=self.commit_sha, roles=evil_roles, seeds=evil_seeds)
        rev_evil, own_evil = self._make_review_and_owner_approvals(self.commit_sha, evil_log_path.read_bytes())
        with self.assertRaises(ForgeError) as evil_ctx:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=evil_log_path.read_bytes(),
                reviewer_approval_bytes=rev_evil,
                owner_approval_bytes=own_evil,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(evil_ctx.exception.code, ROLE_KEY_MISMATCH)
        self.assertIsNone(resolve_ref(self.upstream, "refs/heads/main"))

    def test_06_missing_or_wrong_sha_owner_approval_rejected(self) -> None:
        log_path, contracts_map = _build_v06_log(
            self.tmp, commit_sha=self.commit_sha, roles=self.roles, seeds=self.seeds
        )
        log_bytes = log_path.read_bytes()
        rev, _ = self._make_review_and_owner_approvals(self.commit_sha, log_bytes)
        wrong_sha = "12345678" * 5
        wrong_own = sign_role_record(
            {
                "schema": OWNER_PROMOTE_SCHEMA,
                "commit_sha": wrong_sha,
                "target_ref": "refs/heads/main",
                "log_sha256": sha256_hex(log_bytes),
                "action": "PROMOTE",
            },
            role="owner",
            domain=OWNER_PROMOTE_DOMAIN,
            priv_hex=self.seeds["owner"],
        )
        with self.assertRaises(ForgeError) as ctx_sha:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=log_path.read_bytes(),
                reviewer_approval_bytes=rev,
                owner_approval_bytes=wrong_own,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx_sha.exception.code, COMMIT_SHA_MISMATCH)
        self.assertIsNone(resolve_ref(self.upstream, "refs/heads/main"))

        with self.assertRaises(ForgeError) as ctx_empty:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=log_path.read_bytes(),
                reviewer_approval_bytes=rev,
                owner_approval_bytes=b"",
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx_empty.exception.code, OWNER_APPROVAL_REQUIRED)
        self.assertIsNone(resolve_ref(self.upstream, "refs/heads/main"))

    def test_07_malformed_or_missing_policy_fails_closed(self) -> None:
        empty_repo = init_bare_repo(self.tmp / "no_policy.git")
        with self.assertRaises(ForgeError) as ctx_missing:
            load_and_verify_policy(empty_repo)
        self.assertEqual(ctx_missing.exception.code, POLICY_INVALID)

        commit_files_to_ref(empty_repo, REF_POLICY, {"policy.json": b"{}"}, "malformed policy")
        with self.assertRaises(ForgeError) as ctx_bad:
            load_and_verify_policy(empty_repo)
        self.assertEqual(ctx_bad.exception.code, POLICY_INVALID)

        # Shared key across builder and reviewer violates 4-key separation of duties
        dup_roles = dict(self.roles, reviewer=self.roles["builder"])
        with self.assertRaises(ForgeError) as ctx_dup:
            build_signed_policy(dup_roles, self.seeds["owner"])
        self.assertEqual(ctx_dup.exception.code, POLICY_INVALID)

    def test_08_happy_path_cli_and_live_git_push_promotes_upstream(self) -> None:
        log_path, contracts_map = _build_v06_log(
            self.tmp, commit_sha=self.commit_sha, roles=self.roles, seeds=self.seeds
        )
        rev, own = self._make_review_and_owner_approvals(self.commit_sha, log_path.read_bytes())
        rev_path = self.tmp / "review.json"
        own_path = self.tmp / "owner.json"
        contracts_path = self.tmp / "contracts.json"
        gk_key_path = self.tmp / "gk.key"
        rev_path.write_bytes(rev)
        own_path.write_bytes(own)
        contracts_path.write_bytes(jcs_dumps_bytes(contracts_map))
        gk_key_path.write_text(self.seeds["gatekeeper"], encoding="utf-8")

        import io
        out_buf = io.BytesIO()
        old_stdout = sys.stdout
        try:
            sys.stdout = type("_Buf", (), {"buffer": out_buf})()
            rc = forge_cli(
                [
                    "promote",
                    "--repo",
                    str(self.gatekeeper),
                    "--upstream",
                    str(self.upstream),
                    "--branch",
                    "refs/heads/main",
                    "--commit",
                    self.commit_sha,
                    "--log",
                    str(log_path),
                    "--review",
                    str(rev_path),
                    "--owner-approval",
                    str(own_path),
                    "--gatekeeper-key",
                    str(gk_key_path),
                    "--contracts",
                    str(contracts_path),
                ]
            )
        finally:
            sys.stdout = old_stdout
        self.assertEqual(rc, 0)
        prom_out = json.loads(out_buf.getvalue().decode("utf-8"))
        self.assertTrue(prom_out["ok"])
        self.assertEqual(resolve_ref(self.upstream, "refs/heads/main"), self.commit_sha)
        ledger_oid = resolve_ref(self.gatekeeper, REF_LEDGER)
        self.assertIsNotNone(ledger_oid)

        # Live git push attempting to delete refs/qorhub/ledger triggers pre-receive hook and is refused
        cp_del = run_git(self.work, ["push", "--", "origin", f":{REF_LEDGER}"])
        self.assertNotEqual(cp_del.returncode, 0)
        self.assertIn(REF_DELETE_FORBIDDEN, cp_del.stderr.decode("utf-8", errors="replace"))
        self.assertEqual(resolve_ref(self.gatekeeper, REF_LEDGER), ledger_oid)

    def test_09_hygiene_lf_only_no_secrets_clean_wording(self) -> None:
        forge_dir = _PYTHON_DIR / "qorhub" / "forge"
        banned = re.compile(
            r"\b(proven|proves|anti-cheat|verified skill|attested|attestation|who-held|proof-of-human|provenance|novel|first|sony|ea|activision)\b",
            re.IGNORECASE,
        )
        for p in sorted(forge_dir.rglob("*")):
            if p.is_dir() or "__pycache__" in p.parts:
                continue
            raw = p.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR found in {p}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM found in {p}")
            if p.name == "test_forge.py":
                continue
            text = raw.decode("utf-8")
            self.assertEqual(banned.findall(text), [], f"banned word in {p}")
            self.assertNotIn("Users\\Contr", text, f"personal path in {p}")

    def test_10_b1_live_git_push_through_pre_receive_hook(self) -> None:
        """B1 + S3: real git push of quarantined objects to refs/qorhub/* via pre-receive hook."""
        pusher = init_bare_repo(self.tmp / "pusher.git")
        cp_fetch = run_git(pusher, ["fetch", "--", str(self.gatekeeper), f"{REF_POLICY}:{REF_POLICY}"])
        self.assertEqual(cp_fetch.returncode, 0, cp_fetch.stderr)

        receipt = sign_role_record(
            {"schema": RECEIPT_SCHEMA, "seq": 1},
            role="gatekeeper",
            domain=RECEIPT_DOMAIN,
            priv_hex=self.seeds["gatekeeper"],
        )
        commit_files_to_ref(pusher, REF_LEDGER, {"receipt.json": receipt}, "ledger push")
        cp_ok_ledger = run_git(pusher, ["push", "--", str(self.gatekeeper), f"{REF_LEDGER}:{REF_LEDGER}"])
        self.assertEqual(cp_ok_ledger.returncode, 0, cp_ok_ledger.stderr)

        snap = sign_role_record(
            {"schema": TASK_SNAPSHOT_SCHEMA, "task_id": "T-0009"},
            role="builder",
            domain=TASK_SNAPSHOT_DOMAIN,
            priv_hex=self.seeds["builder"],
        )
        task_ref = "refs/qorhub/tasks/T-0009"
        commit_files_to_ref(pusher, task_ref, {"snapshot.json": snap}, "task snap")
        cp_ok_task = run_git(pusher, ["push", "--", str(self.gatekeeper), f"{task_ref}:{task_ref}"])
        self.assertEqual(cp_ok_task.returncode, 0, cp_ok_task.stderr)

        lesson = sign_role_record(
            {"schema": LESSON_SCHEMA, "summary": "preserve quarantine env"},
            role="reviewer",
            domain=LESSON_DOMAIN,
            priv_hex=self.seeds["reviewer"],
        )
        commit_files_to_ref(pusher, REF_LESSONS, {"lesson.json": lesson}, "lesson 1")
        cp_ok_lesson = run_git(pusher, ["push", "--", str(self.gatekeeper), f"{REF_LESSONS}:{REF_LESSONS}"])
        self.assertEqual(cp_ok_lesson.returncode, 0, cp_ok_lesson.stderr)

        _, new_owner_kid = generate_keypair()
        rotated_roles = dict(self.roles, owner=new_owner_kid)
        rotated_policy = build_signed_policy(
            rotated_roles,
            self.seeds["owner"],
            created_ms=1796980000900,
            allow_owner_rotation=True,
        )
        commit_files_to_ref(pusher, REF_POLICY, {"policy.json": rotated_policy}, "rotate owner")
        cp_ok_pol = run_git(pusher, ["push", "--", str(self.gatekeeper), f"{REF_POLICY}:{REF_POLICY}"])
        self.assertEqual(cp_ok_pol.returncode, 0, cp_ok_pol.stderr)

        commit_files_to_ref(pusher, REF_LESSONS, {"lesson.json": b'{"forged":true}'}, "forged lesson")
        cp_bad = run_git(pusher, ["push", "--", str(self.gatekeeper), f"{REF_LESSONS}:{REF_LESSONS}"])
        self.assertNotEqual(cp_bad.returncode, 0)
        self.assertIn(SIGNATURE_INVALID, cp_bad.stderr.decode("utf-8", errors="replace"))

    def test_11_b2_range_walk_extra_files_and_lessons_fail_closed(self) -> None:
        """B2: missing snapshot, junk->valid range, extra files, untrusted log.jsonl, bad lessons."""
        bad_task = commit_files_to_ref(self.gatekeeper, "refs/qorhub/tasks/T-EMPTY", {"readme.txt": b"hi"}, "no snap")
        with self.assertRaises(ForgeError) as ctx_snap:
            check_ref_updates(self.gatekeeper, [(ZERO_OID, bad_task, "refs/qorhub/tasks/T-EMPTY")])
        self.assertEqual(ctx_snap.exception.code, POLICY_INVALID)

        commit_files_to_ref(self.gatekeeper, "refs/heads/tmp-range", {"junk.txt": b"bad"}, "junk")
        receipt = sign_role_record(
            {"schema": RECEIPT_SCHEMA, "seq": 1},
            role="gatekeeper",
            domain=RECEIPT_DOMAIN,
            priv_hex=self.seeds["gatekeeper"],
        )
        valid_tip = commit_files_to_ref(self.gatekeeper, "refs/heads/tmp-range", {"receipt.json": receipt}, "valid tip")
        with self.assertRaises(ForgeError) as ctx_range:
            check_ref_updates(self.gatekeeper, [(ZERO_OID, valid_tip, REF_LEDGER)])
        self.assertEqual(ctx_range.exception.code, POLICY_INVALID)

        extra_oid = commit_files_to_ref(
            self.gatekeeper,
            "refs/heads/tmp-extra",
            {"receipt.json": receipt, "evil.txt": b"smuggled"},
            "extra file",
        )
        with self.assertRaises(ForgeError) as ctx_extra:
            check_ref_updates(self.gatekeeper, [(ZERO_OID, extra_oid, REF_LEDGER)])
        self.assertEqual(ctx_extra.exception.code, POLICY_INVALID)

        evil_priv, evil_kid = generate_keypair()
        evil_dir = self.tmp / "ledger_evil_log"
        evil_dir.mkdir()
        evil_log, evil_contracts = _build_v06_log(
            evil_dir,
            commit_sha=self.commit_sha,
            roles=dict(self.roles, builder=evil_kid),
            seeds=dict(self.seeds, builder=evil_priv),
        )
        bad_log_oid = commit_files_to_ref(
            self.gatekeeper,
            "refs/heads/tmp-badlog",
            {"log.jsonl": evil_log.read_bytes(), "contracts.json": jcs_dumps_bytes(evil_contracts)},
            "untrusted log",
        )
        with self.assertRaises(ForgeError) as ctx_log:
            check_ref_updates(self.gatekeeper, [(ZERO_OID, bad_log_oid, REF_LEDGER)])
        self.assertEqual(ctx_log.exception.code, ROLE_KEY_MISMATCH)

        bad_lesson_oid = commit_files_to_ref(self.gatekeeper, "refs/heads/tmp-lesson", {"notes.md": b"raw"}, "bad lesson")
        with self.assertRaises(ForgeError) as ctx_les:
            check_ref_updates(self.gatekeeper, [(ZERO_OID, bad_lesson_oid, REF_LESSONS)])
        self.assertEqual(ctx_les.exception.code, POLICY_INVALID)

    def test_12_b3_role_swap_and_contract_pin_mismatch_rejected(self) -> None:
        """B3 + M11: role-swapped log and contract_pin commit SHA mismatch."""
        swap_dir = self.tmp / "swap_log"
        swap_dir.mkdir()
        swap_roles = dict(self.roles, gatekeeper=self.roles["reviewer"], builder=self.roles["owner"])
        swap_seeds = dict(self.seeds, gatekeeper=self.seeds["reviewer"], builder=self.seeds["owner"])
        swap_log, swap_contracts = _build_v06_log(
            swap_dir, commit_sha=self.commit_sha, roles=swap_roles, seeds=swap_seeds
        )
        rev_s, own_s = self._make_review_and_owner_approvals(self.commit_sha, swap_log.read_bytes())
        with self.assertRaises(ForgeError) as ctx_swap:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=swap_log.read_bytes(),
                reviewer_approval_bytes=rev_s,
                owner_approval_bytes=own_s,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=swap_contracts,
            )
        self.assertEqual(ctx_swap.exception.code, ROLE_KEY_MISMATCH)

        other_sha = "abcdef12" * 5
        m11_dir = self.tmp / "m11_log"
        m11_dir.mkdir()
        m11_log, m11_contracts = _build_v06_log(
            m11_dir, commit_sha=other_sha, roles=self.roles, seeds=self.seeds
        )
        rev_m, own_m = self._make_review_and_owner_approvals(self.commit_sha, m11_log.read_bytes())
        with self.assertRaises(ForgeError) as ctx_m11:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=m11_log.read_bytes(),
                reviewer_approval_bytes=rev_m,
                owner_approval_bytes=own_m,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=m11_contracts,
            )
        self.assertEqual(ctx_m11.exception.code, COMMIT_SHA_MISMATCH)

    def test_13_b4_promote_atomic_ledger_failure_and_rollback(self) -> None:
        """B4: ledger failure never moves upstream; upstream failure rolls back ledger."""
        import unittest.mock as mock
        import qorhub.forge.gate as gate_mod

        log_path, contracts_map = _build_v06_log(
            self.tmp, commit_sha=self.commit_sha, roles=self.roles, seeds=self.seeds
        )
        log_bytes = log_path.read_bytes()
        rev, own = self._make_review_and_owner_approvals(self.commit_sha, log_bytes)

        with mock.patch.object(gate_mod, "commit_files_to_ref", side_effect=ForgeError(GIT_ERROR, "disk full")):
            with self.assertRaises(ForgeError) as ctx_led:
                promote(
                    gatekeeper_repo=self.gatekeeper,
                    upstream_remote=self.upstream,
                    branch_ref="refs/heads/main",
                    target_sha=self.commit_sha,
                    log_bytes=log_bytes,
                    reviewer_approval_bytes=rev,
                    owner_approval_bytes=own,
                    gatekeeper_priv_hex=self.seeds["gatekeeper"],
                    contracts=contracts_map,
                )
        self.assertEqual(ctx_led.exception.code, GIT_ERROR)
        self.assertIsNone(resolve_ref(self.upstream, "refs/heads/main"))

        with self.assertRaises(ForgeError) as ctx_up:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.tmp / "nonexistent-upstream.git",
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=log_bytes,
                reviewer_approval_bytes=rev,
                owner_approval_bytes=own,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx_up.exception.code, UPSTREAM_PUSH_FAILED)
        self.assertIsNone(resolve_ref(self.gatekeeper, REF_LEDGER))

    def test_14_b5_mutation_killers_m4_m7_m10_m12_m13(self) -> None:
        """B5: explicit negative tests killing M4, M7, M10, M12, M13."""
        log_path, contracts_map = _build_v06_log(
            self.tmp, commit_sha=self.commit_sha, roles=self.roles, seeds=self.seeds
        )
        log_bytes = log_path.read_bytes()
        log_digest = sha256_hex(log_bytes)
        rev_ok, own_ok = self._make_review_and_owner_approvals(self.commit_sha, log_bytes)

        # M7: tampered Ed25519 signature bytes rejected
        rev_doc = json.loads(rev_ok.decode("utf-8"))
        rev_doc["sig"] = ("0" if rev_doc["sig"][0] != "0" else "1") + rev_doc["sig"][1:]
        with self.assertRaises(ForgeError) as ctx_m7:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=log_bytes,
                reviewer_approval_bytes=jcs_dumps_bytes(rev_doc),
                owner_approval_bytes=own_ok,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx_m7.exception.code, SIGNATURE_INVALID)

        # M13: policy update signed by attacker key rejected
        atk_priv, atk_kid = generate_keypair()
        atk_policy = build_signed_policy(dict(self.roles, owner=atk_kid), atk_priv, created_ms=1796980000800)
        old_pol = resolve_ref(self.gatekeeper, REF_POLICY)
        assert old_pol is not None
        atk_oid = commit_files_to_ref(self.gatekeeper, "refs/heads/atk-pol", {"policy.json": atk_policy}, "atk pol")
        atk_ff_oid = self._commit_tree_from_commit(atk_oid, "atk ff pol", parent_oid=old_pol)
        with self.assertRaises(ForgeError) as ctx_m13:
            check_ref_updates(self.gatekeeper, [(old_pol, atk_ff_oid, REF_POLICY)])
        self.assertEqual(ctx_m13.exception.code, ROLE_KEY_MISMATCH)

        # M4: reviewer approval with wrong commit_sha rejected
        rev_m4 = sign_role_record(
            {
                "schema": REVIEW_SCHEMA,
                "commit_sha": "fedcba98" * 5,
                "target_ref": "refs/heads/main",
                "log_sha256": log_digest,
                "verdict": "ACCEPT",
            },
            role="reviewer",
            domain=REVIEW_DOMAIN,
            priv_hex=self.seeds["reviewer"],
        )
        with self.assertRaises(ForgeError) as ctx_m4:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=log_bytes,
                reviewer_approval_bytes=rev_m4,
                owner_approval_bytes=own_ok,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx_m4.exception.code, COMMIT_SHA_MISMATCH)

        # M10: reviewer verdict != ACCEPT (BLOCK) rejected
        rev_m10 = sign_role_record(
            {
                "schema": REVIEW_SCHEMA,
                "commit_sha": self.commit_sha,
                "target_ref": "refs/heads/main",
                "log_sha256": log_digest,
                "verdict": "BLOCK",
            },
            role="reviewer",
            domain=REVIEW_DOMAIN,
            priv_hex=self.seeds["reviewer"],
        )
        with self.assertRaises(ForgeError) as ctx_m10:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=log_bytes,
                reviewer_approval_bytes=rev_m10,
                owner_approval_bytes=own_ok,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx_m10.exception.code, REVIEWER_APPROVAL_REQUIRED)

        # M12: owner approval with wrong action (HOLD != PROMOTE) rejected
        own_m12 = sign_role_record(
            {
                "schema": OWNER_PROMOTE_SCHEMA,
                "commit_sha": self.commit_sha,
                "target_ref": "refs/heads/main",
                "log_sha256": log_digest,
                "action": "HOLD",
            },
            role="owner",
            domain=OWNER_PROMOTE_DOMAIN,
            priv_hex=self.seeds["owner"],
        )
        with self.assertRaises(ForgeError) as ctx_m12:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/main",
                target_sha=self.commit_sha,
                log_bytes=log_bytes,
                reviewer_approval_bytes=rev_ok,
                owner_approval_bytes=own_m12,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx_m12.exception.code, OWNER_APPROVAL_REQUIRED)

    def test_15_s1_s2_n2_cross_branch_missing_oid_and_env_key(self) -> None:
        """S1 cross-branch replay, S2 missing object -> GIT_ERROR, N2 env: key loading."""
        log_path, contracts_map = _build_v06_log(
            self.tmp, commit_sha=self.commit_sha, roles=self.roles, seeds=self.seeds
        )
        log_bytes = log_path.read_bytes()
        cp_rel = run_git(self.work, ["push", "--", "origin", "HEAD:refs/heads/release"])
        self.assertEqual(cp_rel.returncode, 0, cp_rel.stderr)
        rev_main, own_main = self._make_review_and_owner_approvals(self.commit_sha, log_bytes, "refs/heads/main")
        with self.assertRaises(ForgeError) as ctx_s1:
            promote(
                gatekeeper_repo=self.gatekeeper,
                upstream_remote=self.upstream,
                branch_ref="refs/heads/release",
                target_sha=self.commit_sha,
                log_bytes=log_bytes,
                reviewer_approval_bytes=rev_main,
                owner_approval_bytes=own_main,
                gatekeeper_priv_hex=self.seeds["gatekeeper"],
                contracts=contracts_map,
            )
        self.assertEqual(ctx_s1.exception.code, REVIEWER_APPROVAL_REQUIRED)

        old_pol = resolve_ref(self.gatekeeper, REF_POLICY)
        assert old_pol is not None
        with self.assertRaises(ForgeError) as ctx_s2:
            check_ref_updates(self.gatekeeper, [(old_pol, "a" * 40, REF_POLICY)])
        self.assertEqual(ctx_s2.exception.code, GIT_ERROR)

        os.environ["QORHUB_TEST_SEED_N2"] = self.seeds["owner"]
        try:
            self.assertEqual(_read_hex_key_arg("env:QORHUB_TEST_SEED_N2"), self.seeds["owner"])
        finally:
            os.environ.pop("QORHUB_TEST_SEED_N2", None)


if __name__ == "__main__":
    unittest.main()
