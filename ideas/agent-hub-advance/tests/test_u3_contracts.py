"""U3 tests: --log/--repo/--ref binding, S1/S2/S3/B1/N1 checks, trusted_key_ids (M3), WAIT->HOLD, contract.json."""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from advance_test_support import ADV_DIR, KP, World, _git
from qorhub_advance.__main__ import main as cli_main
from qorhub_advance.git_read import commit_exists_in_repo, is_placeholder_sha, read_git_head, read_git_ref
from qorhub_advance.hub_log import HubLogError, read_hub_log
from qorhub_advance.machine import is_pass_result, next_hop, result_verdict
from qorhub_advance.snapshot import (
    SnapshotError,
    bind_snapshot_to_repo_and_log,
    pr_from_gh_json,
    snapshot_from_dict,
)
from qorhub_contract import (
    CONTRACT_PIN_SCHEMA,
    HOP_SCHEMA,
    LOG_SCHEMA_V06,
    is_pass_exit_code,
    is_pass_verdict,
    jcs_bytes,
    load_and_validate_contract,
    map_exit_code,
    run_vectors,
    sha256_hex,
)
from qorhub_reel.keys import FileKeyProvider, generate_key_file
from qorhub_reel.ledger import make_line, merge_eligible


def _run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli_main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def _sign_v06_entry(entry_no_sig: dict, signer_role: str) -> bytes:
    payload = (
        LOG_SCHEMA_V06.encode("ascii")
        + b"\x00"
        + jcs_bytes(entry_no_sig)
    )
    entry = dict(entry_no_sig)
    entry["sig"] = KP.sign(signer_role, payload).hex()
    return jcs_bytes(entry) + b"\n"


def _build_v06_hub_log(
    commit_head: str,
    contract_path: Path | None = None,
    *,
    pin_valid_until_ms: int = 1795959990000,
    hop_ts_ms: int = 1795950000200,
    hop_commit_head: str | None = None,
    hop_verdict: str = "ACCEPT",
    hop_exit_code: int = 0,
    hop_prev_hash: str | None = None,
    extra_build_commit: str | None = None,
) -> tuple[bytes, str, str]:
    """Build a signed 3-entry (or 4-entry) qorhub.log.v0.6 log bound to ``commit_head``."""
    broker_kid = KP.key_id("BROKER")
    runner_kid = KP.key_id("RUNNER")
    c_sha = sha256_hex(contract_path.read_bytes()) if contract_path and contract_path.is_file() else "a" * 64
    t_sha = "1234567890abcdef1234567890abcdef12345678"
    v_digest = run_vectors()["vectors_digest"]

    e0 = {
        "schema_version": LOG_SCHEMA_V06,
        "seq": 0,
        "ts_ms": 1795950000000,
        "entry_type": "trust_root",
        "task_id": "T-0165",
        "role": "BROKER",
        "key_id": broker_kid,
        "idempotency_key": sha256_hex(b"idem-0"),
        "lease_id": None,
        "prev_hash": "0" * 64,
        "body": {
            "rules_version": "roles.v0.4",
            "roles": [
                {"role": "BROKER", "class": "BROKER", "key_id": broker_kid},
                {"role": "RUNNER", "class": "RUNNER", "key_id": runner_kid},
            ],
            "owner_rp_id": "localhost",
            "owner_origin": "https://localhost",
            "owner_credentials": [
                {
                    "credential_id": "EXAMPLE-CRED",
                    "alg": -8,
                    "public_key": "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc",
                }
            ],
        },
    }
    raw0 = _sign_v06_entry(e0, "BROKER")
    sha0 = sha256_hex(raw0[:-1])

    pin_fields = {
        "schema": CONTRACT_PIN_SCHEMA,
        "trust_root_sha256": sha0,
        "commit_head": commit_head,
        "nonce": "0123456789abcdef0123456789abcdef",
        "valid_until_ms": pin_valid_until_ms,
        "contracts": [
            {
                "package": "qorhub-advance",
                "contract_sha256": c_sha,
                "tree_sha": t_sha,
                "vectors_digest": v_digest,
                "roles": [
                    {"role": "BROKER", "class": "BROKER", "key_id": broker_kid},
                    {"role": "RUNNER", "class": "RUNNER", "key_id": runner_kid},
                ],
            }
        ],
    }
    e1 = {
        "schema_version": LOG_SCHEMA_V06,
        "seq": 1,
        "ts_ms": 1795950000100,
        "entry_type": "contract_pin",
        "task_id": "T-0165",
        "role": "BROKER",
        "key_id": broker_kid,
        "idempotency_key": sha256_hex(b"idem-1"),
        "lease_id": None,
        "prev_hash": sha0,
        "body": {
            "fields": pin_fields,
            "fields_digest": sha256_hex(jcs_bytes(pin_fields)),
            "webauthn": {
                "credential_id": "RVhBTVBMRQ",
                "alg": -8,
                "authenticator_data": "AAAA",
                "client_data_json": "BBBB",
                "signature": "CCCC",
            },
        },
    }
    raw1 = _sign_v06_entry(e1, "BROKER")
    sha1 = sha256_hex(raw1[:-1])

    e2 = {
        "schema_version": LOG_SCHEMA_V06,
        "seq": 2,
        "ts_ms": hop_ts_ms,
        "entry_type": "hop",
        "task_id": "T-0165",
        "role": "RUNNER",
        "key_id": runner_kid,
        "idempotency_key": sha256_hex(b"idem-2"),
        "lease_id": None,
        "prev_hash": hop_prev_hash if hop_prev_hash is not None else sha1,
        "body": {
            "schema": HOP_SCHEMA,
            "package": "qorhub-advance",
            "contract_sha256": c_sha,
            "input_head": f"1:{sha1}",
            "commit_head": hop_commit_head if hop_commit_head is not None else commit_head,
            "consumed_schema": "qorhub.advance.snapshot.v0",
            "emitted_schema": "qorhub.advance.result.v0",
            "byte_rule": "jcs-strict-v1",
            "key_id_format": "ed25519:<64-hex>",
            "output_digest": sha256_hex(b"hop-out"),
            "exit_code": hop_exit_code,
            "verdict": hop_verdict,
            "vectors_digest": v_digest,
        },
    }
    raw2 = _sign_v06_entry(e2, "RUNNER")
    sha2 = sha256_hex(raw2[:-1])
    out = raw0 + raw1 + raw2
    last_seq, last_sha = 2, sha2

    if extra_build_commit is not None:
        e3 = {
            "schema_version": LOG_SCHEMA_V06,
            "seq": 3,
            "ts_ms": hop_ts_ms + 100,
            "entry_type": "build_commit",
            "task_id": "T-0165",
            "role": "RUNNER",
            "key_id": runner_kid,
            "idempotency_key": sha256_hex(b"idem-3"),
            "lease_id": None,
            "prev_hash": sha2,
            "body": {
                "commit": extra_build_commit,
            },
        }
        raw3 = _sign_v06_entry(e3, "RUNNER")
        sha3 = sha256_hex(raw3[:-1])
        out += raw3
        last_seq, last_sha = 3, sha3

    return out, f"{last_seq}:{last_sha}", sha1


class U3ContractAndBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = World()
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls.tmpdir.name)
        cls.trusted_kid = KP.key_id("QorVolution")
        untrusted_key_path = cls.tmp / "untrusted.key"
        cls.untrusted_kid = generate_key_file(untrusted_key_path)
        cls.untrusted_kp = FileKeyProvider(untrusted_key_path)

    @classmethod
    def tearDownClass(cls):
        cls.w.close()
        cls.tmpdir.cleanup()

    def _write_json(self, name: str, obj: dict) -> Path:
        p = self.tmp / name
        p.write_text(json.dumps(obj), encoding="utf-8")
        return p

    def test_untrusted_key_fixture_refused_in_machine_and_cli(self):
        w = self.w
        h = w.heads[1]
        # Build a valid-signature ledger signed by an untrusted FileKeyProvider key.
        untrusted_entries = []
        for item in w.sanity(h):
            e = dict(item)
            e["signer_role"] = "QorVolution"
            untrusted_entries.append(e)
        for item in w.review_items(h):
            e = dict(item)
            e["signer_role"] = "QorVolution"
            untrusted_entries.append(e)
        bad_led = b""
        for e in untrusted_entries:
            bad_led += make_line(bad_led, e, self.untrusted_kp)

        # Without trusted_key_ids, merge_eligible would accept; WITH trusted_key_ids (M3 fix), refused!
        raw = w.snap(
            "AWAITING_CON",
            head=h,
            ledger=bad_led,
            review={"verdict": "PASS", "verdict_head": h},
            pipeline={"reviewed_head": h},
            raw=True,
        )
        raw["trusted_key_ids"] = [self.trusted_kid]
        snap = snapshot_from_dict(raw)
        res = next_hop(snap)
        self.assertEqual(res["kind"], "HARD_STOP")
        self.assertEqual(res["verdict"], "REFUSE")
        self.assertEqual(res["reason"], "LEDGER_INVALID:LEDGER_BAD_SIG")
        self.assertFalse(is_pass_result(res))

        # Direct merge_eligible with untrusted key also refuses when trusted_key_ids is passed.
        ok, _, failed = merge_eligible(
            bad_led,
            h,
            expected_len=bad_led.count(b"\n"),
            trusted_key_ids=[self.trusted_kid],
        )
        self.assertFalse(ok)
        self.assertIn("LEDGER_INVALID:LEDGER_BAD_SIG", failed)

        # CLI --trusted-key refuses untrusted key in DRAFT_UP too (exit 10, REFUSE).
        raw_draft = w.snap("DRAFT_UP", head=h, ledger=bad_led, raw=True)
        snap_path = self._write_json("untrusted_draft.json", raw_draft)
        code, out, _ = _run_cli("next", "--snapshot", str(snap_path), "--trusted-key", self.trusted_kid)
        self.assertEqual(code, 10)
        parsed = json.loads(out)
        self.assertEqual(parsed["kind"], "ESCALATE")
        self.assertEqual(parsed["verdict"], "REFUSE")
        self.assertEqual(parsed["reason"], "LEDGER_INVALID:LEDGER_BAD_SIG")

        # Passing trusted_key_ids matching the actual signer succeeds.
        good_led = w.ledger(*w.sanity(h))
        raw_good = w.snap("DRAFT_UP", head=h, ledger=good_led, raw=True)
        raw_good["trusted_key_ids"] = [self.trusted_kid]
        good_path = self._write_json("trusted_draft.json", raw_good)
        code_ok, out_ok, _ = _run_cli("next", "--snapshot", str(good_path))
        self.assertEqual(code_ok, 0)
        self.assertEqual(json.loads(out_ok)["verdict"], "ACCEPT")

    def test_b1_unbound_placeholder_accepted_and_repo_placeholder_refused(self):
        w = self.w
        real_head = w.heads[2]  # actual HEAD of w.repo
        for bad_hex in ("0" * 40, "3" * 40, "f" * 40):
            # Unbound snapshot parsing preserves prior behavior (supports e2e step 4 stand-ins).
            raw = w.snap("DRAFT_UP", head=w.heads[0], raw=True)
            raw["pr"]["head_sha"] = bad_hex
            snap_unbound = snapshot_from_dict(raw)
            self.assertEqual(snap_unbound.pr["head_sha"], bad_hex)

            snap_file = self._write_json(f"ph_{bad_hex[:4]}.json", raw)
            code_unbound, out_unbound, err_unbound = _run_cli("next", "--snapshot", str(snap_file))
            self.assertEqual(code_unbound, 0, err_unbound)
            self.assertEqual(json.loads(out_unbound)["kind"], "HOP")

            gh_payload = json.dumps(
                {
                    "number": 22,
                    "isDraft": True,
                    "headRefOid": bad_hex,
                    "baseRefOid": w.heads[0],
                    "state": "OPEN",
                }
            )
            self.assertEqual(pr_from_gh_json(gh_payload)["head_sha"], bad_hex)

            # Bound with --repo refuses placeholder heads.
            code_bound, _, err_bound = _run_cli("next", "--snapshot", str(snap_file), "--repo", str(w.repo))
            self.assertEqual(code_bound, 2, err_bound)
            with self.assertRaises(SnapshotError):
                bind_snapshot_to_repo_and_log(snap_unbound, repo_root=w.repo)

            self.assertTrue(is_placeholder_sha(bad_hex))
            self.assertFalse(commit_exists_in_repo(w.repo, bad_hex))

        # Non-repeated hex SHA that does not exist in --repo must be refused.
        fake_non_repeated = "0123456789abcdef0123456789abcdef01234567"
        raw_missing = w.snap("DRAFT_UP", head=fake_non_repeated, raw=True)
        raw_missing["pr"]["base_sha"] = w.heads[0]
        snap_missing = self._write_json("missing_commit.json", raw_missing)
        code, _, err = _run_cli("next", "--snapshot", str(snap_missing), "--repo", str(w.repo))
        self.assertEqual(code, 2, err)

        # Placeholder base_sha ("1"*40, M13 shape) must be refused when --repo is provided.
        raw_bad_base = w.snap("DRAFT_UP", head=real_head, raw=True)
        raw_bad_base["pr"]["base_sha"] = "1" * 40
        snap_bad_base = self._write_json("bad_base.json", raw_bad_base)
        code_base, _, _ = _run_cli("next", "--snapshot", str(snap_bad_base), "--repo", str(w.repo))
        self.assertEqual(code_base, 2)

        # Placeholder review.verdict_head refused when --repo is provided, allowed unbound.
        raw_bad_vh = w.snap("DRAFT_UP", head=real_head, raw=True)
        raw_bad_vh["pr"]["base_sha"] = w.heads[0]
        raw_bad_vh["review"] = {"verdict": None, "verdict_head": "2" * 40}
        snap_bad_vh = self._write_json("bad_vh.json", raw_bad_vh)
        self.assertEqual(_run_cli("next", "--snapshot", str(snap_bad_vh))[0], 0)
        self.assertEqual(_run_cli("next", "--snapshot", str(snap_bad_vh), "--repo", str(w.repo))[0], 2)

    def test_s1_repo_requires_head_or_ref_tip_not_older_commit(self):
        w = self.w
        base_sha = w.heads[0]
        older_sha = w.heads[1]
        head_sha = w.heads[2]
        self.assertEqual(read_git_head(w.repo), head_sha)
        self.assertTrue(commit_exists_in_repo(w.repo, older_sha))

        # Older real commit in repo history must be refused under --repo.
        raw_older = w.snap("DRAFT_UP", head=older_sha, ledger=w.ledger(*w.sanity(older_sha)), raw=True)
        raw_older["pr"]["base_sha"] = base_sha
        snap_older_path = self._write_json("s1_older.json", raw_older)
        code_older, _, err_older = _run_cli("next", "--snapshot", str(snap_older_path), "--repo", str(w.repo))
        self.assertEqual(code_older, 2, err_older)
        with self.assertRaises(SnapshotError):
            bind_snapshot_to_repo_and_log(snapshot_from_dict(raw_older), repo_root=w.repo)

        # Exact HEAD commit passes under --repo.
        raw_head = w.snap("DRAFT_UP", head=head_sha, ledger=w.ledger(*w.sanity(head_sha)), raw=True)
        raw_head["pr"]["base_sha"] = base_sha
        snap_head_path = self._write_json("s1_head.json", raw_head)
        code_head, out_head, err_head = _run_cli("next", "--snapshot", str(snap_head_path), "--repo", str(w.repo))
        self.assertEqual(code_head, 0, err_head)
        res_head = json.loads(out_head)
        self.assertEqual(res_head["verdict"], "ACCEPT")
        self.assertEqual(res_head["detail"]["git_head"], head_sha)

        # Named --ref tip works in an isolated repo with a secondary branch.
        ref_repo = self.tmp / "ref_repo"
        ref_repo.mkdir()
        _git(ref_repo, "init", "-q", "-b", "main")
        (ref_repo / "x.txt").write_bytes(b"v1\n")
        _git(ref_repo, "add", "x.txt")
        _git(ref_repo, "commit", "-q", "-m", "c1")
        c1 = _git(ref_repo, "rev-parse", "HEAD").decode().strip()
        _git(ref_repo, "branch", "feature", c1)
        (ref_repo / "x.txt").write_bytes(b"v2\n")
        _git(ref_repo, "add", "x.txt")
        _git(ref_repo, "commit", "-q", "-m", "c2")
        c2 = _git(ref_repo, "rev-parse", "HEAD").decode().strip()
        self.assertEqual(read_git_ref(ref_repo, "refs/heads/feature"), c1)
        self.assertEqual(read_git_head(ref_repo), c2)

        raw_ref = w.snap("DRAFT_UP", head=c1, raw=True)
        raw_ref["pr"]["base_sha"] = c1
        snap_ref_path = self._write_json("s1_ref.json", raw_ref)
        # Against default HEAD (c2), c1 is refused; against --ref refs/heads/feature (c1), accepted.
        self.assertEqual(_run_cli("next", "--snapshot", str(snap_ref_path), "--repo", str(ref_repo))[0], 2)
        code_ref, out_ref, err_ref = _run_cli(
            "next", "--snapshot", str(snap_ref_path), "--repo", str(ref_repo), "--ref", "refs/heads/feature"
        )
        self.assertEqual(code_ref, 0, err_ref)
        res_ref = json.loads(out_ref)
        self.assertEqual(res_ref["detail"]["git_head"], c1)
        self.assertEqual(res_ref["detail"]["git_ref"], "refs/heads/feature")
        # --ref without --repo is refused.
        self.assertEqual(_run_cli("next", "--snapshot", str(snap_ref_path), "--ref", "refs/heads/feature")[0], 2)

    def test_s2_no_silent_flag_omission_bypasses(self):
        w = self.w
        base_sha = w.heads[0]
        head_sha = w.heads[2]
        log_bytes, expected_log_head, _ = _build_v06_hub_log(head_sha)
        log_path = self.tmp / "s2_hub.v06.jsonl"
        log_path.write_bytes(log_bytes)

        led = w.ledger(*w.sanity(head_sha))

        # 1) snapshot.log_head non-null and --log omitted -> REFUSE (both unbound and --repo).
        raw_claim = w.snap("DRAFT_UP", head=head_sha, ledger=led, raw=True)
        raw_claim["pr"]["base_sha"] = base_sha
        raw_claim["log_head"] = expected_log_head
        snap_claim = self._write_json("s2_claim_no_log.json", raw_claim)
        self.assertEqual(_run_cli("next", "--snapshot", str(snap_claim))[0], 2)
        self.assertEqual(_run_cli("next", "--snapshot", str(snap_claim), "--repo", str(w.repo))[0], 2)

        # 2) --log passed without --repo -> REFUSE.
        self.assertEqual(_run_cli("next", "--snapshot", str(snap_claim), "--log", str(log_path))[0], 2)

        # 3) --log passed and snapshot.log_head is missing or null -> REFUSE.
        raw_no_lh = w.snap("DRAFT_UP", head=head_sha, ledger=led, raw=True)
        raw_no_lh["pr"]["base_sha"] = base_sha
        snap_no_lh = self._write_json("s2_no_lh.json", raw_no_lh)
        self.assertEqual(
            _run_cli("next", "--snapshot", str(snap_no_lh), "--log", str(log_path), "--repo", str(w.repo))[0],
            2,
        )
        raw_null_lh = dict(raw_no_lh, log_head=None)
        snap_null_lh = self._write_json("s2_null_lh.json", raw_null_lh)
        self.assertEqual(
            _run_cli("next", "--snapshot", str(snap_null_lh), "--log", str(log_path), "--repo", str(w.repo))[0],
            2,
        )

        # 4) Bound log whose last hop verdict != "ACCEPT" (e.g. REJECT or HOLD) -> NEVER yields ACCEPT.
        for bad_verdict, bad_code in (("REJECT", 20), ("HOLD", 11)):
            bad_log_bytes, bad_log_head, _ = _build_v06_hub_log(
                head_sha, hop_verdict=bad_verdict, hop_exit_code=bad_code
            )
            bad_log_path = self.tmp / f"s2_hop_{bad_verdict}.jsonl"
            bad_log_path.write_bytes(bad_log_bytes)
            self.assertEqual(read_hub_log(bad_log_path, repo_root=w.repo)["last_hop"]["verdict"], bad_verdict)
            raw_bad_hop = w.snap("DRAFT_UP", head=head_sha, ledger=led, raw=True)
            raw_bad_hop["pr"]["base_sha"] = base_sha
            raw_bad_hop["log_head"] = bad_log_head
            snap_bad_hop = self._write_json(f"s2_hop_{bad_verdict}.json", raw_bad_hop)
            code, out, _ = _run_cli(
                "next",
                "--snapshot",
                str(snap_bad_hop),
                "--log",
                str(bad_log_path),
                "--repo",
                str(w.repo),
            )
            self.assertNotEqual(code, 0)
            self.assertEqual(code, 2)
            self.assertEqual(out, "")

    def test_s3_m5_snapshot_log_head_mismatch_refused(self):
        w = self.w
        base_sha = w.heads[0]
        head_sha = w.heads[2]
        log_bytes, _, _ = _build_v06_hub_log(head_sha)
        log_path = self.tmp / "m5_hub.jsonl"
        log_path.write_bytes(log_bytes)

        led = w.ledger(*w.sanity(head_sha))
        raw = w.snap("DRAFT_UP", head=head_sha, ledger=led, raw=True)
        raw["pr"]["base_sha"] = base_sha
        raw["log_head"] = "1:" + "a" * 64
        snap_path = self._write_json("m5_mismatch.json", raw)

        with self.assertRaises(SnapshotError):
            bind_snapshot_to_repo_and_log(snapshot_from_dict(raw), repo_root=w.repo, log_path=log_path)
        self.assertEqual(
            _run_cli("next", "--snapshot", str(snap_path), "--log", str(log_path), "--repo", str(w.repo))[0],
            2,
        )

    def test_s3_m12_broken_prev_hash_chain_refused(self):
        w = self.w
        base_sha = w.heads[0]
        head_sha = w.heads[2]
        bad_bytes, bad_head, _ = _build_v06_hub_log(head_sha, hop_prev_hash="f" * 64)
        bad_log = self.tmp / "m12_prev_hash.jsonl"
        bad_log.write_bytes(bad_bytes)

        with self.assertRaises(HubLogError) as cm:
            read_hub_log(bad_log, repo_root=w.repo)
        self.assertIn("prev_hash", str(cm.exception))

        raw = w.snap("DRAFT_UP", head=head_sha, ledger=w.ledger(*w.sanity(head_sha)), raw=True)
        raw["pr"]["base_sha"] = base_sha
        raw["log_head"] = bad_head
        snap_path = self._write_json("m12_snap.json", raw)
        self.assertEqual(
            _run_cli("next", "--snapshot", str(snap_path), "--log", str(bad_log), "--repo", str(w.repo))[0],
            2,
        )

    def test_s3_m13_hop_after_pin_expiry_refused(self):
        w = self.w
        base_sha = w.heads[0]
        head_sha = w.heads[2]
        valid_until = 1795959990000

        # Boundary: ts_ms == valid_until_ms passes.
        ok_bytes, _, _ = _build_v06_hub_log(head_sha, pin_valid_until_ms=valid_until, hop_ts_ms=valid_until)
        ok_log = self.tmp / "m13_boundary_ok.jsonl"
        ok_log.write_bytes(ok_bytes)
        self.assertEqual(read_hub_log(ok_log, repo_root=w.repo)["entry_count"], 3)

        # Expired: ts_ms == valid_until_ms + 1 must be refused.
        exp_bytes, exp_head, _ = _build_v06_hub_log(
            head_sha, pin_valid_until_ms=valid_until, hop_ts_ms=valid_until + 1
        )
        exp_log = self.tmp / "m13_expired.jsonl"
        exp_log.write_bytes(exp_bytes)
        with self.assertRaises(HubLogError):
            read_hub_log(exp_log, repo_root=w.repo)

        raw = w.snap("DRAFT_UP", head=head_sha, ledger=w.ledger(*w.sanity(head_sha)), raw=True)
        raw["pr"]["base_sha"] = base_sha
        raw["log_head"] = exp_head
        snap_path = self._write_json("m13_snap.json", raw)
        self.assertEqual(
            _run_cli("next", "--snapshot", str(snap_path), "--log", str(exp_log), "--repo", str(w.repo))[0],
            2,
        )

    def test_s3_m14_log_commit_absent_from_repo_refused(self):
        w = self.w
        base_sha = w.heads[0]
        head_sha = w.heads[2]
        absent_commit = "1234567890abcdef1234567890abcdef12345678"
        self.assertFalse(commit_exists_in_repo(w.repo, absent_commit))

        # 1) Log pinned to an absent commit: accepted without repo, refused with repo.
        absent_bytes, _, _ = _build_v06_hub_log(absent_commit)
        absent_log = self.tmp / "m14_absent_pin.jsonl"
        absent_log.write_bytes(absent_bytes)
        self.assertEqual(read_hub_log(absent_log)["commit_head"], absent_commit)
        with self.assertRaises(HubLogError):
            read_hub_log(absent_log, repo_root=w.repo)

        # 2) Log pinned to real HEAD, with an extra build_commit entry citing an absent commit: CLI must refuse.
        extra_bytes, extra_head, _ = _build_v06_hub_log(head_sha, extra_build_commit=absent_commit)
        extra_log = self.tmp / "m14_absent_extra.jsonl"
        extra_log.write_bytes(extra_bytes)
        self.assertEqual(read_hub_log(extra_log)["log_head"], extra_head)
        with self.assertRaises(HubLogError):
            read_hub_log(extra_log, repo_root=w.repo)

        raw = w.snap("DRAFT_UP", head=head_sha, ledger=w.ledger(*w.sanity(head_sha)), raw=True)
        raw["pr"]["base_sha"] = base_sha
        raw["log_head"] = extra_head
        snap_path = self._write_json("m14_snap.json", raw)
        self.assertEqual(
            _run_cli("next", "--snapshot", str(snap_path), "--log", str(extra_log), "--repo", str(w.repo))[0],
            2,
        )

    def test_s3_m15_loose_non_commit_refused_and_n1_loose_hash_verified(self):
        loose_repo = self.tmp / "loose_repo"
        loose_repo.mkdir()
        _git(loose_repo, "init", "-q", "-b", "main")
        (loose_repo / "a.txt").write_bytes(b"loose-content\n")
        _git(loose_repo, "add", "a.txt")
        _git(loose_repo, "commit", "-q", "-m", "loose-commit")
        commit_sha = _git(loose_repo, "rev-parse", "HEAD").decode().strip()
        tree_sha = _git(loose_repo, "rev-parse", "HEAD^{tree}").decode().strip()
        blob_sha = _git(loose_repo, "rev-parse", "HEAD:a.txt").decode().strip()

        obj_root = loose_repo / ".git" / "objects"
        self.assertTrue((obj_root / commit_sha[:2] / commit_sha[2:]).is_file())
        self.assertTrue((obj_root / tree_sha[:2] / tree_sha[2:]).is_file())
        self.assertTrue((obj_root / blob_sha[:2] / blob_sha[2:]).is_file())

        # M15: loose blob and loose tree objects are never counted as commits.
        self.assertTrue(commit_exists_in_repo(loose_repo, commit_sha))
        self.assertFalse(commit_exists_in_repo(loose_repo, tree_sha))
        self.assertFalse(commit_exists_in_repo(loose_repo, blob_sha))

        # N1: planting a loose commit under a mismatched SHA-1 path must be refused.
        real_loose_bytes = (obj_root / commit_sha[:2] / commit_sha[2:]).read_bytes()
        raw_commit = zlib.decompress(real_loose_bytes)
        self.assertEqual(hashlib.sha1(raw_commit).hexdigest(), commit_sha)
        planted_sha = "abcdef0123456789abcdef0123456789abcdef01"
        planted_path = obj_root / planted_sha[:2] / planted_sha[2:]
        planted_path.parent.mkdir(parents=True, exist_ok=True)
        planted_path.write_bytes(real_loose_bytes)
        self.assertFalse(commit_exists_in_repo(loose_repo, planted_sha))

        raw_planted = self.w.snap("DRAFT_UP", head=planted_sha, raw=True)
        raw_planted["pr"]["base_sha"] = commit_sha
        snap_planted = self._write_json("n1_planted.json", raw_planted)
        self.assertEqual(_run_cli("next", "--snapshot", str(snap_planted), "--repo", str(loose_repo))[0], 2)

        # Corrupt header length in a loose object at its own hash check must fail too.
        head_file = loose_repo / ".git" / "HEAD"
        orig_head_text = head_file.read_text(encoding="utf-8")
        try:
            for non_commit in (tree_sha, blob_sha):
                head_file.write_text(non_commit + "\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    read_git_head(loose_repo)
        finally:
            head_file.write_text(orig_head_text, encoding="utf-8")

    def test_s3_m16_hop_commit_head_mismatch_vs_pin_refused(self):
        w = self.w
        base_sha = w.heads[0]
        other_real_sha = w.heads[1]
        head_sha = w.heads[2]
        mm_bytes, mm_head, _ = _build_v06_hub_log(head_sha, hop_commit_head=other_real_sha)
        mm_log = self.tmp / "m16_hop_commit.jsonl"
        mm_log.write_bytes(mm_bytes)

        with self.assertRaises(HubLogError) as cm:
            read_hub_log(mm_log, repo_root=w.repo)
        self.assertIn("INTERFACE_HOP_COMMIT_HEAD_MISMATCH", str(cm.exception))

        raw = w.snap("DRAFT_UP", head=head_sha, ledger=w.ledger(*w.sanity(head_sha)), raw=True)
        raw["pr"]["base_sha"] = base_sha
        raw["log_head"] = mm_head
        snap_path = self._write_json("m16_snap.json", raw)
        self.assertEqual(
            _run_cli("next", "--snapshot", str(snap_path), "--log", str(mm_log), "--repo", str(w.repo))[0],
            2,
        )

    def test_real_log_and_repo_transition_and_packed_repo(self):
        w = self.w
        base_sha = w.heads[0]
        head_sha = w.heads[2]  # actual HEAD of w.repo
        self.assertEqual(read_git_head(w.repo), head_sha)

        log_bytes, expected_log_head, _ = _build_v06_hub_log(head_sha)
        log_path = self.tmp / "hub.v06.jsonl"
        log_path.write_bytes(log_bytes)

        led = w.ledger(*w.sanity(head_sha))
        raw = w.snap("DRAFT_UP", head=head_sha, ledger=led, raw=True)
        raw["pr"]["base_sha"] = base_sha
        raw["trusted_key_ids"] = [self.trusted_kid]
        raw["log_head"] = expected_log_head
        snap_path = self._write_json("real_bound.json", raw)

        code, out, err = _run_cli(
            "next",
            "--snapshot",
            str(snap_path),
            "--log",
            str(log_path),
            "--repo",
            str(w.repo),
        )
        self.assertEqual(code, 0, err)
        res = json.loads(out)
        self.assertEqual(res["kind"], "HOP")
        self.assertEqual(res["to_state"], "SANITY_OK")
        self.assertEqual(res["verdict"], "ACCEPT")
        self.assertFalse(res["executes"])
        self.assertEqual(res["detail"]["log_head"], expected_log_head)
        self.assertEqual(res["detail"]["git_head"], head_sha)
        self.assertEqual(res["detail"]["commit_head"], head_sha)

        # Mismatch between hub log commit_head and snapshot pr.head_sha must be refused.
        other_log_bytes, other_log_head, _ = _build_v06_hub_log(w.heads[1])
        other_log = self.tmp / "hub.other.jsonl"
        other_log.write_bytes(other_log_bytes)
        raw_mm = dict(raw, log_head=other_log_head)
        snap_mm_path = self._write_json("real_bound_mm.json", raw_mm)
        code_mm, _, _ = _run_cli(
            "next",
            "--snapshot",
            str(snap_mm_path),
            "--log",
            str(other_log),
            "--repo",
            str(w.repo),
        )
        self.assertEqual(code_mm, 2)

        # Tampered log line signature must be refused.
        tampered_log = self.tmp / "hub.tampered.jsonl"
        tampered_log.write_bytes(log_bytes.replace(b'"exit_code":0', b'"exit_code":1'))
        with self.assertRaises(HubLogError):
            read_hub_log(tampered_log, repo_root=w.repo)
        code_tamp, _, _ = _run_cli(
            "next",
            "--snapshot",
            str(snap_path),
            "--log",
            str(tampered_log),
            "--repo",
            str(w.repo),
        )
        self.assertEqual(code_tamp, 2)

        # Verify pure-Python git lookup also works after git gc packs objects & refs.
        packed_repo = self.tmp / "packed_repo"
        packed_repo.mkdir()
        _git(packed_repo, "init", "-q", "-b", "main")
        (packed_repo / "a.txt").write_bytes(b"packed\n")
        _git(packed_repo, "add", "a.txt")
        _git(packed_repo, "commit", "-q", "-m", "packed-commit")
        p_head = _git(packed_repo, "rev-parse", "HEAD").decode().strip()
        _git(packed_repo, "gc", "--quiet", "--aggressive")
        self.assertEqual(read_git_head(packed_repo), p_head)
        self.assertTrue(commit_exists_in_repo(packed_repo, p_head))

    def test_wait_maps_to_hold_and_never_counts_as_pass(self):
        w = self.w
        h = w.heads[2]
        # BUILD_OPEN with OPEN task -> WAIT (AG-MAIN turn)
        snap = w.snap("BUILD_OPEN", pr=False)
        res = next_hop(snap)
        self.assertEqual(res["kind"], "WAIT")
        self.assertEqual(res["verdict"], "HOLD")
        self.assertEqual(result_verdict(res), "HOLD")
        self.assertFalse(is_pass_verdict(res["verdict"]))
        self.assertFalse(is_pass_result(res))

        # CLI must exit non-zero (11 -> HOLD) for WAIT, never 0.
        raw_wait = w.snap("BUILD_OPEN", pr=False, raw=True)
        wait_path = self._write_json("wait_snap.json", raw_wait)
        code, out, err = _run_cli("next", "--snapshot", str(wait_path))
        self.assertEqual(code, 11, err)
        parsed = json.loads(out)
        self.assertEqual(parsed["kind"], "WAIT")
        self.assertEqual(parsed["verdict"], "HOLD")

        # Validate contract.json maps 11 -> HOLD and never treats HOLD as pass.
        contract_path = ADV_DIR / "contract.json"
        expected_vd = run_vectors()["vectors_digest"]
        contract = load_and_validate_contract(
            contract_path,
            verify_tree_sha=True,
            expected_vectors_digest=expected_vd,
        )
        self.assertEqual(map_exit_code(contract, 11), "HOLD")
        self.assertFalse(is_pass_exit_code(contract, 11))
        self.assertFalse(is_pass_exit_code(contract, 10))
        self.assertFalse(is_pass_exit_code(contract, 2))
        self.assertTrue(is_pass_exit_code(contract, 0))
        # Ensure bind_snapshot_to_repo_and_log rejects mismatched snapshot log_head.
        raw_lh = w.snap("DRAFT_UP", head=h, raw=True)
        raw_lh["log_head"] = "0:" + "a" * 64
        snap_lh = snapshot_from_dict(raw_lh)
        log_bytes, _, _ = _build_v06_hub_log(h, contract_path=contract_path)
        log_p = self.tmp / "hub.lh.jsonl"
        log_p.write_bytes(log_bytes)
        with self.assertRaises(SnapshotError):
            bind_snapshot_to_repo_and_log(snap_lh, repo_root=w.repo, log_path=log_p)


if __name__ == "__main__":
    unittest.main()
