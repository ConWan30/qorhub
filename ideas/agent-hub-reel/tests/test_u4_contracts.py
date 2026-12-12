"""U4 contract integration tests for agent-hub-reel.

Covers:
1. Per-role key files (RoleKeyProvider / --role-keys) avoiding REEL_SELF_REPRODUCED.
2. Refusal exit-code set wired to the shared verdict map (checker exit 20 -> REFUSED).
3. Native checker step/adapter calling qorhub_replay.checker.check_log_bytes directly
   so a tampered hub log is refused natively during record/compare.
4. env_needs preconditions (clean_tree and unsupported env_needs fail closed).
5. contract.json validation (--check-tree --check-vectors) and package LF/word hygiene.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from reel_test_support import (  # noqa: F401
    CHECKER_DIR,
    EXAMPLES,
    KP,
    REEL_DIR,
    REPO_ROOT,
    TempRepoMixin,
    git,
    pins_for,
    state_script,
)
from qorhub_reel.__main__ import main as cli_main  # noqa: E402
from qorhub_reel.canon import SchemaError, jcs_bytes, sha256_hex  # noqa: E402
from qorhub_reel import checker_step as checker_step_mod  # noqa: E402
from qorhub_reel.checker_step import (  # noqa: E402
    CHECKER_VERDICT_MAP,
    NATIVE_CHECKER_REGISTRY,
    SHARED_VERDICT_MAP,
    EnvNeedError,
    check_env_needs,
    load_env_needs_from_contract,
    map_exit_verdict,
    refusal_exit_codes,
    run_checker_step,
    verify_log_with_checker,
)
from qorhub_reel.compare import reproduces  # noqa: E402
from qorhub_reel.keys import (  # noqa: E402
    ExampleKeyProvider,
    FileKeyProvider,
    KeyFileError,
    RoleKeyProvider,
    generate_key_file,
    parse_role_keys_spec,
    provider_for,
)
from qorhub_reel.ledger import append_line, parse_ledger  # noqa: E402
from qorhub_reel.manifest import manifest_bytes, parse_manifest_bytes  # noqa: E402
from qorhub_reel.runner import REFUSE_EXIT_CODES, StateRefusal, record, run_cli_step  # noqa: E402
from qorhub_reel.script import script_sha256, validate_script  # noqa: E402

BASELINE_LOG = CHECKER_DIR / "tests" / "fixtures" / "t0070" / "baseline-single.jsonl"
CONTRACT_DIR = REPO_ROOT / "ideas" / "agent-hub-contract"
if CONTRACT_DIR.is_dir() and str(CONTRACT_DIR) not in sys.path:
    sys.path.insert(0, str(CONTRACT_DIR))


def _run_cli(*argv, env=None):
    out, err = io.StringIO(), io.StringIO()
    old = dict(os.environ)
    try:
        if env is not None:
            os.environ.update(env)
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = cli_main(list(argv))
            except SystemExit as exc:
                code = exc.code
    finally:
        os.environ.clear()
        os.environ.update(old)
    return code, out.getvalue(), err.getvalue()


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _build_v05_log_pair() -> tuple[bytes, bytes, str]:
    """Build a valid canonical v0.5 log (ACCEPT, exit 0) and a tampered copy (REJECT, exit 20)."""
    entries = [json.loads(line) for line in BASELINE_LOG.read_text(encoding="utf-8").splitlines() if line.strip()]

    role_keys: dict[str, Ed25519PrivateKey] = {}
    for idx, role_rec in enumerate(entries[0]["body"]["roles"]):
        seed = sha256_hex(f"u4-test-role:{idx}:{role_rec['role']}".encode("utf-8"))
        priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
        role_keys[role_rec["role"]] = priv
        role_rec["key_id"] = "ed25519:" + priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

    owner_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sha256_hex(b"u4-test-owner")))
    owner_pub = owner_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    cred_id = _b64u(b"u4-test-cred-000")
    entries[0]["body"]["owner_credentials"][0]["credential_id"] = cred_id
    entries[0]["body"]["owner_credentials"][0]["public_key"] = _b64u(owner_pub)

    prev_hash = "0" * 64
    raw_lines: list[bytes] = []
    trust_root_sha = ""
    approval_fields_override: dict[str, str] = {}

    for i, entry in enumerate(entries):
        entry["schema_version"] = "qorhub.log.v0.5"
        entry["prev_hash"] = prev_hash
        priv = role_keys[entry["role"]]
        entry["key_id"] = "ed25519:" + priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

        if entry["entry_type"] == "approval":
            fields = entry["body"]["fields"]
            fields["trust_root_sha256"] = trust_root_sha
            fields["log_head_sha256"] = prev_hash
            for fld, mapped in approval_fields_override.items():
                fields[fld] = mapped
            fields_digest = sha256_hex(jcs_bytes(fields))
            entry["body"]["fields_digest"] = fields_digest
            wa = entry["body"]["webauthn"]
            wa["credential_id"] = cred_id
            auth_data = base64.urlsafe_b64decode(wa["authenticator_data"] + "==")
            client_obj = json.loads(base64.urlsafe_b64decode(wa["client_data_json"] + "==").decode("utf-8"))
            client_obj["challenge"] = _b64u(bytes.fromhex(fields_digest))
            client_bytes = jcs_bytes(client_obj)
            wa["client_data_json"] = _b64u(client_bytes)
            msg = auth_data + bytes.fromhex(sha256_hex(client_bytes))
            wa["signature"] = _b64u(owner_priv.sign(msg))

        unsigned = {k: v for k, v in entry.items() if k != "sig"}
        sig = priv.sign(b"qorhub.log.v0.5\x00" + jcs_bytes(unsigned)).hex()
        entry["sig"] = sig
        line_bytes = jcs_bytes(entry)
        raw_lines.append(line_bytes)
        line_hash = sha256_hex(line_bytes)
        prev_hash = line_hash

        if i == 0:
            trust_root_sha = line_hash
        elif entry["entry_type"] == "tests_run" and entry["body"]["target"] == "BUILD":
            approval_fields_override["tests_run_entry_sha256"] = line_hash
        elif entry["entry_type"] == "blast_radius":
            approval_fields_override["blast_radius_entry_sha256"] = line_hash
        elif entry["entry_type"] == "reveal":
            approval_fields_override["reveal_entry_sha256"] = line_hash
        elif entry["entry_type"] == "adequacy_review":
            approval_fields_override["adequacy_review_entry_sha256"] = line_hash

    good_log = b"\n".join(raw_lines) + b"\n"

    # Tamper seq 1 body while keeping valid JCS JSON + original signature (triggers BAD_SIGNATURE / exit 20).
    tampered_entries = [copy.deepcopy(e) for e in entries]
    tampered_entries[1]["body"]["repo"] = "org/tampered-repo"
    tampered_log = b"\n".join(jcs_bytes(e) for e in tampered_entries) + b"\n"
    return good_log, tampered_log, trust_root_sha


def _build_v06_repo_and_log(tmp_path: Path) -> tuple[Path, Path, str]:
    """Create a temp git repo with a valid committed contract.json and matching v0.6 log."""
    from qorhub_contract.constants import (
        BYTE_RULE_ID,
        CONTRACT_PIN_SCHEMA,
        CONTRACT_SCHEMA,
        HOP_SCHEMA,
        KEY_ID_FORMAT,
        LOG_SCHEMA_V06,
    )
    from qorhub_contract.tree import compute_tree_sha
    from qorhub_contract.vectors import run_vectors

    mod_path = REPO_ROOT / "ideas" / "agent-hub-v0.4" / "check_examples.py"
    spec = importlib.util.spec_from_file_location("qorhub_reel_test_v04_examples", mod_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load v0.4 examples module at {mod_path}")
    ce = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ce)

    vd = run_vectors()["vectors_digest"]
    repo = tmp_path / "v06_repo"
    pkg_dir = repo / "ideas" / "pkg-alpha"
    pkg_dir.mkdir(parents=True)
    (pkg_dir / "mod.py").write_bytes(b"VALUE = 1\n")
    contract_alpha = {
        "schema": CONTRACT_SCHEMA,
        "package": "pkg-alpha",
        "tree_sha": compute_tree_sha(pkg_dir),
        "consumes": [],
        "emits": [LOG_SCHEMA_V06],
        "byte_rule": BYTE_RULE_ID,
        "key_id_format": KEY_ID_FORMAT,
        "verdict_map": {"0": "ACCEPT", "10": "HOLD", "20": "REJECT"},
        "env_needs": ["clean_tree"],
        "vectors_digest": vd,
    }
    (pkg_dir / "contract.json").write_bytes(jcs_bytes(contract_alpha))

    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "core.autocrlf", "false")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "v06 fixture")
    commit_head = git(repo, "rev-parse", "HEAD").stdout.decode("ascii").strip()

    def sign_v06(entry: dict) -> dict:
        e = dict(entry)
        unsigned = b"qorhub.log.v0.6\x00" + jcs_bytes(e)
        e["sig"] = ce.ed_sign(ce.seed(e["role"]), unsigned).hex()
        return e

    cred_id = "RXhhbXBsZUNyZWQx"
    tr_body = ce.trust_root_body()
    tr_body["owner_credentials"][0]["credential_id"] = cred_id
    tr = sign_v06(
        {
            "schema_version": LOG_SCHEMA_V06,
            "seq": 0,
            "ts_ms": 1795950000000,
            "entry_type": "trust_root",
            "task_id": "TASK-V06",
            "role": "BROKER",
            "key_id": ce.key_id("BROKER"),
            "idempotency_key": sha256_hex(b"v06-tr"),
            "lease_id": None,
            "prev_hash": "0" * 64,
            "body": tr_body,
        }
    )
    root_sha = sha256_hex(jcs_bytes(tr))

    fields = {
        "schema": CONTRACT_PIN_SCHEMA,
        "trust_root_sha256": root_sha,
        "commit_head": commit_head,
        "nonce": "a1b2c3d4" * 4,
        "valid_until_ms": 1795959990000,
        "contracts": [
            {
                "package": "pkg-alpha",
                "contract_sha256": sha256_hex(jcs_bytes(contract_alpha)),
                "tree_sha": contract_alpha["tree_sha"],
                "vectors_digest": vd,
                "roles": [
                    {"role": "BUILDER-B", "class": "BUILDER", "key_id": ce.key_id("BUILDER-B")},
                ],
            }
        ],
    }
    fields_digest = sha256_hex(jcs_bytes(fields))
    cdj = json.dumps(
        {
            "type": "webauthn.get",
            "challenge": _b64u(bytes.fromhex(fields_digest)),
            "origin": ce.ORIGIN,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    ad = hashlib.sha256(ce.RP.encode("utf-8")).digest() + b"\x05" + (1).to_bytes(4, "big")
    wa_sig = ce.ed_sign(ce.OWNER_SEED, ad + hashlib.sha256(cdj).digest())
    pin_entry = sign_v06(
        {
            "schema_version": LOG_SCHEMA_V06,
            "seq": 1,
            "ts_ms": 1795950001000,
            "entry_type": "contract_pin",
            "task_id": "TASK-V06",
            "role": "BROKER",
            "key_id": ce.key_id("BROKER"),
            "idempotency_key": sha256_hex(b"v06-pin-1"),
            "lease_id": None,
            "prev_hash": root_sha,
            "body": {
                "fields": fields,
                "fields_digest": fields_digest,
                "webauthn": {
                    "credential_id": cred_id,
                    "alg": -8,
                    "authenticator_data": _b64u(ad),
                    "client_data_json": _b64u(cdj),
                    "signature": _b64u(wa_sig),
                },
            },
        }
    )
    pin_sha = sha256_hex(jcs_bytes(pin_entry))
    hop_entry = sign_v06(
        {
            "schema_version": LOG_SCHEMA_V06,
            "seq": 2,
            "ts_ms": 1795950002000,
            "entry_type": "hop",
            "task_id": "TASK-V06",
            "role": "BUILDER-B",
            "key_id": ce.key_id("BUILDER-B"),
            "idempotency_key": sha256_hex(b"v06-hop-2"),
            "lease_id": None,
            "prev_hash": pin_sha,
            "body": {
                "schema": HOP_SCHEMA,
                "package": "pkg-alpha",
                "contract_sha256": sha256_hex(jcs_bytes(contract_alpha)),
                "input_head": f"1:{pin_sha}",
                "commit_head": commit_head,
                "consumed_schema": None,
                "emitted_schema": LOG_SCHEMA_V06,
                "byte_rule": BYTE_RULE_ID,
                "key_id_format": KEY_ID_FORMAT,
                "output_digest": sha256_hex(b"hop-out-2"),
                "exit_code": 0,
                "verdict": "ACCEPT",
                "vectors_digest": vd,
            },
        }
    )

    log_path = tmp_path / "v06.jsonl"
    log_path.write_bytes(b"".join(jcs_bytes(e) + b"\n" for e in (tr, pin_entry, hop_entry)))
    return repo, log_path, root_sha


class PerRoleKeyTests(TempRepoMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        os.environ.pop("QORHUB_KEY_PATH", None)
        os.environ.pop("QORHUB_ROLE_KEYS", None)
        self.author_key = self.tmp / "keys" / "author.ed25519"
        self.repro_key = self.tmp / "keys" / "reproducer.ed25519"
        self.author_kid = generate_key_file(self.author_key)
        self.repro_kid = generate_key_file(self.repro_key)
        self.assertNotEqual(self.author_kid, self.repro_kid)

    def test_single_file_key_provider_triggers_self_reproduced_while_role_keys_pass(self):
        script = state_script()
        reg = {
            "canon_sorted": lambda **kw: {"ok": True, "n": len(kw["entries"])},
            "chain_tip": lambda **kw: {"tip": "0" * 64},
            "check_signed_flag": lambda **kw: (_ for _ in ()).throw(
                __import__("qorhub_reel.runner", fromlist=["StateRefusal"]).StateRefusal("UNSIGNED")
            )
            if not kw["entry"].get("signed")
            else {"accepted": kw["entry"]["id"]},
        }

        # Single FileKeyProvider signs both AUTHOR and REPRODUCER with the same key -> REEL_SELF_REPRODUCED.
        single_kp = FileKeyProvider(self.author_key)
        a_single = record(
            script,
            repo_root=self.repo,
            task_id="T-0166",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="AUTHOR",
            agent="agent-a",
            key_provider=single_kp,
            state_registry=reg,
            measure_timing=False,
        )
        b_single = record(
            script,
            repo_root=self.repo,
            task_id="T-0166",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="REPRODUCER",
            agent="agent-b",
            key_provider=single_kp,
            state_registry=reg,
            measure_timing=False,
        )
        ok_single, codes_single = reproduces(a_single, b_single, pins_for(a_single))
        self.assertFalse(ok_single)
        self.assertEqual(codes_single, ["REEL_SELF_REPRODUCED"])

        # RoleKeyProvider signs AUTHOR and REPRODUCER with distinct per-role keys -> reproduces cleanly.
        role_kp = RoleKeyProvider({"AUTHOR": self.author_key, "REPRODUCER": self.repro_key})
        a_role = record(
            script,
            repo_root=self.repo,
            task_id="T-0166",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="AUTHOR",
            agent="agent-a",
            key_provider=role_kp,
            state_registry=reg,
            measure_timing=False,
        )
        b_role = record(
            script,
            repo_root=self.repo,
            task_id="T-0166",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="REPRODUCER",
            agent="agent-b",
            key_provider=role_kp,
            state_registry=reg,
            measure_timing=False,
        )
        self.assertEqual(a_role["sig"]["key_id"], self.author_kid)
        self.assertEqual(b_role["sig"]["key_id"], self.repro_kid)
        pins = pins_for(a_role, trusted_key_ids=[self.author_kid, self.repro_kid])
        self.assertEqual(reproduces(a_role, b_role, pins), (True, []))

    def test_cli_role_keys_record_compare_key_id_and_ledger_append(self):
        script_path = self.tmp / "state.script.json"
        script_path.write_bytes(jcs_bytes(state_script()))
        reg_path = str(EXAMPLES / "state_registry_example.py")

        a_out = self.tmp / "out-a"
        b_out = self.tmp / "out-b"
        rk_args = ["--role-keys", f"AUTHOR={self.author_key}", "--role-keys", f"REPRODUCER={self.repro_key}"]

        rc_a, out_a, err_a = _run_cli(
            "record",
            "--script", str(script_path),
            "--repo", str(self.repo),
            "--task-id", "T-0166",
            "--base-sha", self.head,
            "--role", "AUTHOR",
            "--agent", "agent-a",
            "--state-registry", reg_path,
            "--no-timing",
            *rk_args,
            "--out", str(a_out),
        )
        self.assertEqual(rc_a, 0, err_a)
        self.assertEqual(json.loads(out_a)["key_id"], self.author_kid)
        self.assertIs(json.loads(out_a)["example_only_key"], False)

        # Also exercise JSON role-keys file.
        rk_json = self.tmp / "role_keys.json"
        rk_json.write_bytes(jcs_bytes({"AUTHOR": str(self.author_key), "REPRODUCER": str(self.repro_key)}))

        rc_b, out_b, err_b = _run_cli(
            "record",
            "--script", str(script_path),
            "--repo", str(self.repo),
            "--task-id", "T-0166",
            "--base-sha", self.head,
            "--role", "REPRODUCER",
            "--agent", "agent-b",
            "--state-registry", reg_path,
            "--no-timing",
            "--role-keys", str(rk_json),
            "--out", str(b_out),
        )
        self.assertEqual(rc_b, 0, err_b)
        self.assertEqual(json.loads(out_b)["key_id"], self.repro_kid)

        am = parse_manifest_bytes((a_out / "reel.manifest.json").read_bytes())
        pins_path = self.tmp / "pins.json"
        pins_path.write_bytes(jcs_bytes(pins_for(am, trusted_key_ids=[self.author_kid, self.repro_kid])))
        rc_cmp, out_cmp, err_cmp = _run_cli(
            "compare",
            "--author", str(a_out / "reel.manifest.json"),
            "--reproducer", str(b_out / "reel.manifest.json"),
            "--pins", str(pins_path),
        )
        self.assertEqual(rc_cmp, 0, err_cmp)
        self.assertIs(json.loads(out_cmp)["ok"], True)

        # key-id with --role-keys
        rc_k, out_k, err_k = _run_cli("key-id", *rk_args, "--role", "REPRODUCER")
        self.assertEqual(rc_k, 0, err_k)
        self.assertEqual(json.loads(out_k), {"key_id": self.repro_kid, "role": "REPRODUCER", "example_only_key": False})

        # ledger-append with --role-keys signs with signer_role's key
        led = self.tmp / "led.jsonl"
        entry_p = self.tmp / "entry.json"
        entry_p.write_bytes(jcs_bytes({
            "task_id": "T-0166",
            "head_sha": self.head,
            "item": "SCOPE_OK",
            "status": "PASS",
            "reason_code": "",
            "artifact_sha256": None,
            "signer_role": "AUTHOR",
        }))
        rc_l, out_l, err_l = _run_cli("ledger-append", "--ledger", str(led), "--entry", str(entry_p), *rk_args)
        self.assertEqual(rc_l, 0, err_l)
        self.assertEqual(json.loads(out_l)["key_id"], self.author_kid)
        self.assertEqual(parse_ledger(led.read_bytes())[0]["key_id"], self.author_kid)

    def test_role_keys_fail_closed_and_windows_drive_spec(self):
        # Missing role in RoleKeyProvider fails closed.
        kp = RoleKeyProvider({"AUTHOR": self.author_key})
        with self.assertRaises(KeyFileError):
            kp.key_id("REPRODUCER")
        with self.assertRaises(KeyFileError):
            provider_for(self.author_key, role_keys={"AUTHOR": self.author_key})

        # Unusable file or missing role on CLI fails closed with exit 2 and no writes.
        script_path = self.tmp / "state.script.json"
        script_path.write_bytes(jcs_bytes(state_script()))
        out_dir = self.tmp / "out-fail"
        rc, _, _ = _run_cli(
            "record",
            "--script", str(script_path),
            "--repo", str(self.repo),
            "--task-id", "T-0166",
            "--base-sha", self.head,
            "--role", "REPRODUCER",
            "--agent", "agent-b",
            "--state-registry", str(EXAMPLES / "state_registry_example.py"),
            "--role-keys", f"AUTHOR={self.author_key}",
            "--out", str(out_dir),
        )
        self.assertEqual(rc, 2)
        self.assertFalse(out_dir.exists())

        # Windows drive-letter path with ROLE:C:\... and ROLE=C:\... parses without breaking on drive ':'.
        parsed_colon = parse_role_keys_spec([r"AUTHOR:C:\keys\author.ed25519", r"REPRODUCER:D:\keys\repro.ed25519"])
        self.assertEqual(parsed_colon, {
            "AUTHOR": r"C:\keys\author.ed25519",
            "REPRODUCER": r"D:\keys\repro.ed25519",
        })
        parsed_eq = parse_role_keys_spec([r"AUTHOR=C:\keys\author.ed25519"])
        self.assertEqual(parsed_eq, {"AUTHOR": r"C:\keys\author.ed25519"})

        # Existing FileKeyProvider compatibility.
        self.assertIsInstance(provider_for(None), ExampleKeyProvider)
        self.assertIsInstance(provider_for(self.author_key), FileKeyProvider)


class SharedVerdictMapTests(TempRepoMixin, unittest.TestCase):
    def test_refuse_exit_codes_include_checker_20(self):
        self.assertEqual(REFUSE_EXIT_CODES, (2, 10, 20))
        self.assertEqual(refusal_exit_codes(SHARED_VERDICT_MAP), (2, 10, 20))
        self.assertEqual(refusal_exit_codes(CHECKER_VERDICT_MAP), (20,))
        self.assertEqual(map_exit_verdict(20, CHECKER_VERDICT_MAP), "REJECT")
        self.assertEqual(map_exit_verdict(10, CHECKER_VERDICT_MAP), "HOLD")

        with self.assertRaises(SchemaError):
            refusal_exit_codes({"0": "NOT_A_VERDICT"})

    def test_cli_step_maps_qorhub_replay_exit_20_to_refused(self):
        good_log, tampered_log, pin = _build_v05_log_pair()
        good_path = self.tmp / "good.jsonl"
        bad_path = self.tmp / "tampered.jsonl"
        good_path.write_bytes(good_log)
        bad_path.write_bytes(tampered_log)

        step_good = {
            "step_id": "replay_good",
            "action": {
                "argv": [
                    "{python}", "-m", "qorhub_replay",
                    "--log", str(good_path),
                    "--trust-root-pin", pin,
                    "--mode", "v0.5-canonical",
                    "--optional-checks", "none",
                ],
                "pythonpath": ["ideas/agent-hub-checker"],
            },
            "expect": "OK",
            "observe": "stdout_exit",
            "normalize": ["lf_only", "sort_keys"],
        }
        step_tampered = {
            "step_id": "replay_tampered",
            "action": {
                "argv": [
                    "{python}", "-m", "qorhub_replay",
                    "--log", str(bad_path),
                    "--trust-root-pin", pin,
                    "--mode", "v0.5-canonical",
                    "--optional-checks", "none",
                ],
                "pythonpath": ["ideas/agent-hub-checker"],
            },
            "expect": "REFUSE",
            "observe": "stdout_exit",
            "normalize": ["lf_only", "sort_keys"],
        }
        outcome_ok, obs_ok = run_cli_step(step_good, REPO_ROOT)
        self.assertEqual(outcome_ok, "OK", obs_ok)

        outcome_bad, obs_bad = run_cli_step(step_tampered, REPO_ROOT)
        self.assertEqual(outcome_bad, "REFUSED", obs_bad)
        self.assertTrue(obs_bad.startswith(b"exit:20\n"))


class NativeCheckerStepTests(TempRepoMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.good_log, self.tampered_log, self.pin = _build_v05_log_pair()
        self.good_path = self.tmp / "good.jsonl"
        self.tampered_path = self.tmp / "tampered.jsonl"
        self.good_path.write_bytes(self.good_log)
        self.tampered_path.write_bytes(self.tampered_log)
        self.author_key = self.tmp / "keys" / "author.ed25519"
        self.repro_key = self.tmp / "keys" / "reproducer.ed25519"
        self.author_kid = generate_key_file(self.author_key)
        self.repro_kid = generate_key_file(self.repro_key)
        self.role_kp = RoleKeyProvider({"AUTHOR": self.author_key, "REPRODUCER": self.repro_key})

    def _checker_script(self, log_path: Path) -> dict:
        s = {
            "schema": "qorhub.reel.script.v0",
            "script_id": "native-checker-u4.v0",
            "adapter": "checker",
            "declares_guard": True,
            "steps": [
                {
                    "step_id": "verify_hub_log",
                    "action": {
                        "log_path": str(log_path),
                        "trust_root_pin": self.pin,
                        "mode": "v0.5-canonical",
                        "optional_checks": "none",
                    },
                    "expect": "OK",
                    "observe": "checker_report",
                    "normalize": ["sort_keys"],
                },
                {
                    "step_id": "refuse_bad_pin",
                    "action": {
                        "log_path": str(log_path),
                        "trust_root_pin": "invalid-pin",
                        "mode": "v0.5-canonical",
                        "optional_checks": "none",
                    },
                    "expect": "REFUSE",
                    "observe": "checker_report",
                    "normalize": ["sort_keys"],
                },
            ],
        }
        return validate_script(s)

    def test_native_checker_adapter_accepts_good_and_refuses_tampered_log(self):
        # 1. Good log: AUTHOR + REPRODUCER match and reproduce with REFUSE guard step.
        good_script = self._checker_script(self.good_path)
        a = record(
            good_script,
            repo_root=self.repo,
            task_id="T-0166",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="AUTHOR",
            agent="agent-a",
            key_provider=self.role_kp,
            measure_timing=False,
        )
        b = record(
            good_script,
            repo_root=self.repo,
            task_id="T-0166",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="REPRODUCER",
            agent="agent-b",
            key_provider=self.role_kp,
            measure_timing=False,
        )
        self.assertEqual([st["outcome"] for st in a["steps"]], ["OK", "REFUSED"])
        pins = {
            "head_sha": self.head,
            "script_sha256": script_sha256(good_script),
            "declares_guard": True,
            "trusted_key_ids": [self.author_kid, self.repro_kid],
        }
        self.assertEqual(reproduces(a, b, pins), (True, []))

        # 2. Tampered log against the same script (expect OK) is refused natively at step 0 and fails compare.
        target = self.tmp / "target.jsonl"
        target.write_bytes(self.good_log)
        t_script = self._checker_script(target)
        a_t = record(
            t_script,
            repo_root=self.repo,
            task_id="T-0166",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="AUTHOR",
            agent="agent-a",
            key_provider=self.role_kp,
            measure_timing=False,
        )
        target.write_bytes(self.tampered_log)
        b_t = record(
            t_script,
            repo_root=self.repo,
            task_id="T-0166",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="REPRODUCER",
            agent="agent-b",
            key_provider=self.role_kp,
            measure_timing=False,
        )
        self.assertEqual(b_t["steps"][0]["outcome"], "REFUSED")
        pins_t = {
            "head_sha": self.head,
            "script_sha256": script_sha256(t_script),
            "declares_guard": True,
            "trusted_key_ids": [self.author_kid, self.repro_kid],
        }
        ok, codes = reproduces(a_t, b_t, pins_t)
        self.assertFalse(ok)
        self.assertEqual(codes, ["REEL_STEP_DIVERGED"])

        # 3. Script expecting REFUSE on tampered log records REFUSED and counts coverage.refuse_steps == 1.
        refuse_script = {
            "schema": "qorhub.reel.script.v0",
            "script_id": "native-checker-refuse.v0",
            "adapter": "checker",
            "declares_guard": True,
            "steps": [
                {
                    "step_id": "refuse_tampered",
                    "action": {
                        "log_path": str(self.tampered_path),
                        "trust_root_pin": self.pin,
                        "mode": "v0.5-canonical",
                        "optional_checks": "none",
                    },
                    "expect": "REFUSE",
                    "observe": "checker_report",
                    "normalize": ["sort_keys"],
                }
            ],
        }
        m_ref = record(
            refuse_script,
            repo_root=self.repo,
            task_id="T-0166",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="AUTHOR",
            agent="agent-a",
            key_provider=self.role_kp,
            measure_timing=False,
        )
        self.assertEqual(m_ref["steps"][0]["outcome"], "REFUSED")
        self.assertEqual(m_ref["coverage"], {"ok_steps": 0, "refuse_steps": 1})

    def test_builtin_state_registry_checks_log_without_external_bridge(self):
        script = {
            "schema": "qorhub.reel.script.v0",
            "script_id": "native-state-check-log.v0",
            "adapter": "state",
            "declares_guard": True,
            "steps": [
                {
                    "step_id": "good_log",
                    "action": {"fn": "check_log", "args": {"log_path": str(self.good_path), "trust_root_pin": self.pin}},
                    "expect": "OK",
                    "observe": "value",
                    "normalize": ["sort_keys"],
                },
                {
                    "step_id": "tampered_log",
                    "action": {"fn": "check_log", "args": {"log_path": str(self.tampered_path), "trust_root_pin": self.pin}},
                    "expect": "REFUSE",
                    "observe": "value",
                    "normalize": ["sort_keys"],
                },
            ],
        }
        m = record(
            script,
            repo_root=self.repo,
            task_id="T-0166",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="AUTHOR",
            agent="agent-a",
            key_provider=self.role_kp,
            state_registry=None,
            measure_timing=False,
        )
        self.assertEqual([s["outcome"] for s in m["steps"]], ["OK", "REFUSED"])

    def test_v06_repo_root_forwarded_by_verify_log_run_checker_step_and_state(self):
        v06_repo, v06_log, v06_pin = _build_v06_repo_and_log(self.tmp)

        wrong_repo = self.tmp / "wrong_repo"
        wrong_pkg = wrong_repo / "ideas" / "pkg-alpha"
        wrong_pkg.mkdir(parents=True)
        (wrong_pkg / "mod.py").write_bytes(b"VALUE = 999\n")
        (wrong_pkg / "contract.json").write_bytes((v06_repo / "ideas" / "pkg-alpha" / "contract.json").read_bytes())
        git(wrong_repo, "init", "-q", "-b", "main")
        git(wrong_repo, "config", "core.autocrlf", "false")
        git(wrong_repo, "add", ".")
        git(wrong_repo, "commit", "-q", "-m", "wrong repo")

        # 1) verify_log_with_checker: valid repo_root -> ACCEPT/0; None -> PARTIAL/11; wrong -> non-ACCEPT
        rep_ok, code_ok = verify_log_with_checker(v06_log, v06_pin, repo_root=v06_repo)
        self.assertEqual(code_ok, 0, rep_ok)
        self.assertEqual(rep_ok["verdict"], "ACCEPT")

        rep_none, code_none = verify_log_with_checker(v06_log, v06_pin, repo_root=None)
        self.assertEqual(code_none, 11, rep_none)
        self.assertEqual(rep_none["verdict"], "PARTIAL")

        rep_wrong, code_wrong = verify_log_with_checker(v06_log, v06_pin, repo_root=wrong_repo)
        self.assertNotEqual(code_wrong, 0)
        self.assertNotEqual(rep_wrong["verdict"], "ACCEPT")

        # 2) run_checker_step: defaults to passed repo_root, honors explicit action['repo_root'] (including None)
        step_default = {
            "step_id": "v06_default_root",
            "action": {"log_path": str(v06_log), "trust_root_pin": v06_pin},
            "expect": "OK",
            "observe": "checker_report",
            "normalize": ["sort_keys"],
        }
        outcome_ok, obs_ok = run_checker_step(step_default, v06_repo)
        self.assertEqual(outcome_ok, "OK")
        self.assertEqual(json.loads(obs_ok)["verdict"], "ACCEPT")

        step_none = {
            "step_id": "v06_explicit_none",
            "action": {"log_path": str(v06_log), "trust_root_pin": v06_pin, "repo_root": None},
            "expect": "EXIT:11",
            "observe": "checker_report",
            "normalize": ["sort_keys"],
        }
        outcome_none, obs_none = run_checker_step(step_none, v06_repo)
        self.assertEqual(outcome_none, "EXIT:11")
        self.assertEqual(json.loads(obs_none)["verdict"], "PARTIAL")

        step_wrong = {
            "step_id": "v06_wrong_root",
            "action": {"log_path": str(v06_log), "trust_root_pin": v06_pin, "repo_root": str(wrong_repo)},
            "expect": "OK",
            "observe": "checker_report",
            "normalize": ["sort_keys"],
        }
        outcome_wrong, obs_wrong = run_checker_step(step_wrong, v06_repo)
        self.assertNotEqual(outcome_wrong, "OK")
        self.assertNotEqual(json.loads(obs_wrong)["verdict"], "ACCEPT")

        # 3) validate_script accepts optional repo_root (string or None) on checker steps
        v06_script = validate_script(
            {
                "schema": "qorhub.reel.script.v0",
                "script_id": "v06-checker-root.v0",
                "adapter": "checker",
                "declares_guard": True,
                "steps": [
                    step_default,
                    {
                        "step_id": "v06_guard_no_root",
                        "action": {"log_path": str(v06_log), "trust_root_pin": v06_pin, "repo_root": None},
                        "expect": "EXIT:11",
                        "observe": "checker_report",
                        "normalize": ["sort_keys"],
                    },
                ],
            }
        )
        m_v06 = record(
            v06_script,
            repo_root=v06_repo,
            task_id="T-0203",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=git(v06_repo, "rev-parse", "HEAD").stdout.decode("ascii").strip(),
            role="AUTHOR",
            agent="agent-a",
            key_provider=self.role_kp,
            measure_timing=False,
        )
        self.assertEqual([s["outcome"] for s in m_v06["steps"]], ["OK", "EXIT:11"])

        # 4) Built-in state verify_writer_log / check_log accept repo_root
        res_state = NATIVE_CHECKER_REGISTRY["verify_writer_log"](
            str(v06_log), v06_pin, repo_root=str(v06_repo)
        )
        self.assertEqual(res_state["verdict"], "ACCEPT")
        with self.assertRaises(StateRefusal):
            NATIVE_CHECKER_REGISTRY["verify_writer_log"](str(v06_log), v06_pin, repo_root=None)

    def test_verify_writer_log_refuses_tampered_even_with_declares_guard_false(self):
        # SHOULD-2: verify_writer_log refuses on any non-ACCEPT verdict; tampered log cannot reproduce as (True, []).
        with self.assertRaises(StateRefusal):
            NATIVE_CHECKER_REGISTRY["verify_writer_log"](str(self.tampered_path), self.pin)

        script = validate_script(
            {
                "schema": "qorhub.reel.script.v0",
                "script_id": "state-verify-writer-log-noguard.v0",
                "adapter": "state",
                "declares_guard": False,
                "steps": [
                    {
                        "step_id": "verify_log",
                        "action": {
                            "fn": "verify_writer_log",
                            "args": {"log_path": str(self.tampered_path), "trust_root_pin": self.pin},
                        },
                        "expect": "OK",
                        "observe": "value",
                        "normalize": ["sort_keys"],
                    }
                ],
            }
        )
        a = record(
            script,
            repo_root=self.repo,
            task_id="T-0203",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="AUTHOR",
            agent="agent-a",
            key_provider=self.role_kp,
            measure_timing=False,
        )
        b = record(
            script,
            repo_root=self.repo,
            task_id="T-0203",
            repo="ConWan30/qor-loop",
            pr_number=None,
            base_sha=self.head,
            role="REPRODUCER",
            agent="agent-b",
            key_provider=self.role_kp,
            measure_timing=False,
        )
        self.assertEqual(a["steps"][0]["outcome"], "REFUSED")
        self.assertEqual(b["steps"][0]["outcome"], "REFUSED")
        pins = {
            "head_sha": self.head,
            "script_sha256": script_sha256(script),
            "declares_guard": False,
            "trusted_key_ids": [self.author_kid, self.repro_kid],
        }
        ok, codes = reproduces(a, b, pins)
        self.assertFalse(ok)
        self.assertEqual(codes, ["REEL_STEP_DIVERGED"])


class EnvNeedsTests(TempRepoMixin, unittest.TestCase):
    def test_clean_tree_env_need_enforced(self):
        # Clean repo passes.
        check_env_needs(["clean_tree"], repo_root=self.repo, git_state_info={"clean_tree": True})

        # Dirty tree fails closed before running steps.
        (self.repo / "dirty.txt").write_bytes(b"dirty\n")
        with self.assertRaises(EnvNeedError) as ctx:
            record(
                state_script(),
                repo_root=self.repo,
                task_id="T-0166",
                repo="ConWan30/qor-loop",
                pr_number=None,
                base_sha=self.head,
                role="AUTHOR",
                agent="agent-a",
                key_provider=KP,
                state_registry={},
                env_needs=["clean_tree"],
                measure_timing=False,
            )
        self.assertEqual(ctx.exception.code, "ENV_DIRTY_TREE")

        # Unavailable git -> clean_tree is UNKNOWN -> fails closed.
        with self.assertRaises(EnvNeedError) as ctx2:
            record(
                state_script(),
                repo_root=self.repo,
                task_id="T-0166",
                repo="ConWan30/qor-loop",
                pr_number=None,
                base_sha=self.head,
                role="AUTHOR",
                agent="agent-a",
                key_provider=KP,
                state_registry={},
                git_exe="git-definitely-not-installed-u4",
                env_needs=["clean_tree"],
                measure_timing=False,
            )
        self.assertEqual(ctx2.exception.code, "ENV_DIRTY_TREE")

    def test_unsupported_env_need_and_cli_enforcement(self):
        with self.assertRaises(EnvNeedError) as ctx:
            check_env_needs(["gpu_required"], repo_root=self.repo, git_state_info={"clean_tree": True})
        self.assertEqual(ctx.exception.code, "ENV_NEED_UNSUPPORTED")

        script_path = self.tmp / "state.script.json"
        script_path.write_bytes(jcs_bytes(state_script()))
        (self.repo / "dirty.txt").write_bytes(b"dirty\n")
        out_dir = self.tmp / "out-dirty"
        rc, out, _ = _run_cli(
            "record",
            "--script", str(script_path),
            "--repo", str(self.repo),
            "--task-id", "T-0166",
            "--base-sha", self.head,
            "--role", "AUTHOR",
            "--agent", "agent-a",
            "--state-registry", str(EXAMPLES / "state_registry_example.py"),
            "--env-need", "clean_tree",
            "--out", str(out_dir),
        )
        self.assertEqual(rc, 10)
        self.assertEqual(json.loads(out)["reject_codes"], ["ENV_DIRTY_TREE"])
        self.assertFalse(out_dir.exists())

    def test_empty_env_needs_and_missing_contract_refuse_exit_2(self):
        # SHOULD-3 & NIT-1 (M10): empty env_needs override and missing contract.json refuse exit 2 with no writes.
        script_path = self.tmp / "state.script.json"
        script_path.write_bytes(jcs_bytes(state_script()))
        (self.repo / "dirty.txt").write_bytes(b"dirty\n")

        empty_contract = self.tmp / "empty_env_needs.json"
        empty_contract.write_bytes(jcs_bytes({"env_needs": []}))
        out_empty = self.tmp / "out-empty-needs"
        rc_empty, _, err_empty = _run_cli(
            "record",
            "--script", str(script_path),
            "--repo", str(self.repo),
            "--task-id", "T-0203",
            "--base-sha", self.head,
            "--role", "AUTHOR",
            "--agent", "agent-a",
            "--state-registry", str(EXAMPLES / "state_registry_example.py"),
            "--contract", str(empty_contract),
            "--out", str(out_empty),
        )
        self.assertEqual(rc_empty, 2, err_empty)
        self.assertIn("ENV_NEEDS_EMPTY", err_empty)
        self.assertFalse(out_empty.exists())

        with self.assertRaises(EnvNeedError) as ctx_empty:
            load_env_needs_from_contract(empty_contract)
        self.assertEqual(ctx_empty.exception.code, "ENV_NEEDS_EMPTY")

        missing_contract = self.tmp / "missing_contract.json"
        out_missing = self.tmp / "out-missing-contract"
        rc_missing, _, err_missing = _run_cli(
            "record",
            "--script", str(script_path),
            "--repo", str(self.repo),
            "--task-id", "T-0203",
            "--base-sha", self.head,
            "--role", "AUTHOR",
            "--agent", "agent-a",
            "--state-registry", str(EXAMPLES / "state_registry_example.py"),
            "--contract", str(missing_contract),
            "--out", str(out_missing),
        )
        self.assertEqual(rc_missing, 2, err_missing)
        self.assertIn("ENV_CONTRACT_MISSING", err_missing)
        self.assertFalse(out_missing.exists())

        with self.assertRaises(EnvNeedError) as ctx_missing:
            load_env_needs_from_contract(missing_contract)
        self.assertEqual(ctx_missing.exception.code, "ENV_CONTRACT_MISSING")

        # Absent package contract.json also refuses via API and CLI with exit 2 (never silently []).
        absent_pkg_contract = self.tmp / "absent_pkg_contract.json"
        with mock.patch.object(checker_step_mod, "_PACKAGE_CONTRACT_PATH", absent_pkg_contract):
            with self.assertRaises(EnvNeedError) as ctx_pkg:
                load_env_needs_from_contract()
            self.assertEqual(ctx_pkg.exception.code, "ENV_CONTRACT_MISSING")

            out_absent = self.tmp / "out-absent-pkg-contract"
            rc_absent, _, err_absent = _run_cli(
                "record",
                "--script", str(script_path),
                "--repo", str(self.repo),
                "--task-id", "T-0203",
                "--base-sha", self.head,
                "--role", "AUTHOR",
                "--agent", "agent-a",
                "--state-registry", str(EXAMPLES / "state_registry_example.py"),
                "--out", str(out_absent),
            )
            self.assertEqual(rc_absent, 2, err_absent)
            self.assertIn("ENV_CONTRACT_MISSING", err_absent)
            self.assertFalse(out_absent.exists())


class ContractAndHygieneTests(unittest.TestCase):
    def test_contract_json_validates_against_tree_and_vectors(self):
        contract_path = REEL_DIR / "contract.json"
        if not contract_path.is_file():
            self.skipTest("contract.json not generated yet")
        if not CONTRACT_DIR.is_dir():
            self.skipTest("agent-hub-contract sibling package not present")
        from qorhub_contract.schema import load_and_validate_contract
        from qorhub_contract.vectors import run_vectors

        digest = run_vectors()["vectors_digest"]
        c = load_and_validate_contract(
            contract_path,
            canonical_only=True,
            verify_tree_sha=True,
            expected_vectors_digest=digest,
        )
        self.assertEqual(c["package"], "qorhub-reel")
        self.assertEqual(c["env_needs"], ["clean_tree"])
        self.assertEqual(c["verdict_map"], SHARED_VERDICT_MAP)
        self.assertEqual(refusal_exit_codes(c["verdict_map"]), refusal_exit_codes(SHARED_VERDICT_MAP))
        self.assertEqual(map_exit_verdict(10, c), map_exit_verdict(10, SHARED_VERDICT_MAP))
        self.assertEqual(map_exit_verdict(20, c), "REJECT")
        self.assertNotIn(b"\r", contract_path.read_bytes())

    def test_u4_files_lf_only_and_clean_wording(self):
        banned = (
            re.compile(r"\b" + "prove" + r"n\b", re.IGNORECASE),
            re.compile(r"\b" + "prove" + r"s\b", re.IGNORECASE),
            re.compile("anti" + "-cheat", re.IGNORECASE),
            re.compile("verified" + r"\s+" + "skill", re.IGNORECASE),
            re.compile(r"\b" + "attest" + r"ed\b", re.IGNORECASE),
            re.compile(r"\b" + "attest" + r"ation\b", re.IGNORECASE),
            re.compile(r"\b" + "nov" + r"el\b", re.IGNORECASE),
            re.compile(r"\b" + "fir" + r"st\b", re.IGNORECASE),
            re.compile(r"\b" + "so" + r"ny\b", re.IGNORECASE),
            re.compile(r"\b" + "acti" + r"vision\b", re.IGNORECASE),
        )
        for rel in (
            ".gitattributes",
            "qorhub_reel/checker_step.py",
            "qorhub_reel/keys.py",
            "qorhub_reel/_deps.py",
            "qorhub_reel/script.py",
            "tests/test_u4_contracts.py",
        ):
            p = REEL_DIR / rel
            raw = p.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR byte found in {rel}")
            text = raw.decode("utf-8")
            for pat in banned:
                self.assertIsNone(pat.search(text), f"{pat.pattern} matched in {rel}")


if __name__ == "__main__":
    unittest.main()
