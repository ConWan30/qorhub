"""Acceptance and scenario tests for the T-0091 one-task shadow loop."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
LOOP_DIR = REPO_ROOT / "ideas" / "agent-hub-loop"
CHECKER_DIR = REPO_ROOT / "ideas" / "agent-hub-checker"
WRITER_DIR = REPO_ROOT / "ideas" / "agent-hub-writer"
CONTRACT_DIR = REPO_ROOT / "ideas" / "agent-hub-contract"

for _p in (str(LOOP_DIR), str(CHECKER_DIR), str(WRITER_DIR), str(CONTRACT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from qorhub_contract.constants import BYTE_RULE_ID, CONTRACT_PIN_SCHEMA, CONTRACT_SCHEMA, HOP_SCHEMA, KEY_ID_FORMAT, LOG_SCHEMA_V06  # noqa: E402
from qorhub_contract.schema import load_and_validate_contract, validate_hop_body  # noqa: E402
from qorhub_contract.strict_jcs import jcs_bytes, parse_canonical_jcs_bytes, sha256_hex  # noqa: E402
from qorhub_contract.tree import compute_tree_sha  # noqa: E402
from qorhub_contract.vectors import run_vectors  # noqa: E402
from qorhub_loop.loop import SCENARIOS, run_log, run_scenario  # noqa: E402
from qorhub_loop.__main__ import main as cli_main  # noqa: E402


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _load_v04_examples():
    mod_path = REPO_ROOT / "ideas" / "agent-hub-v0.4" / "check_examples.py"
    spec = importlib.util.spec_from_file_location("qorhub_loop_test_v04_examples", mod_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load v0.4 examples module at {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git_run(repo: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        {
            "GIT_AUTHOR_NAME": "ConWan30",
            "GIT_AUTHOR_EMAIL": "218774523+ConWan30@users.noreply.github.com",
            "GIT_COMMITTER_NAME": "ConWan30",
            "GIT_COMMITTER_EMAIL": "218774523+ConWan30@users.noreply.github.com",
            "GIT_AUTHOR_DATE": "2026-12-10T00:00:00Z",
            "GIT_COMMITTER_DATE": "2026-12-10T00:00:00Z",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _build_v06_repo_and_log(tmp_path: Path) -> tuple[Path, Path, str, str]:
    """Create a temp git repo with a valid committed contract.json and matching v0.6 log."""
    ce = _load_v04_examples()
    vd = run_vectors()["vectors_digest"]

    repo = tmp_path / "repo"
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

    _git_run(repo, "init", "-q", "-b", "main")
    _git_run(repo, "config", "core.autocrlf", "false")
    _git_run(repo, "add", ".")
    _git_run(repo, "commit", "-q", "-m", "fixture commit")
    commit_head = _git_run(repo, "rev-parse", "HEAD")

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
            "challenge": base64.urlsafe_b64encode(bytes.fromhex(fields_digest)).rstrip(b"=").decode("ascii"),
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
                    "authenticator_data": base64.urlsafe_b64encode(ad).rstrip(b"=").decode("ascii"),
                    "client_data_json": base64.urlsafe_b64encode(cdj).rstrip(b"=").decode("ascii"),
                    "signature": base64.urlsafe_b64encode(wa_sig).rstrip(b"=").decode("ascii"),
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
    return repo, log_path, root_sha, commit_head


class TestShadowLoop(unittest.TestCase):
    def _run_cli(self, scenario: str, out_dir: Path) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join([str(LOOP_DIR), str(CHECKER_DIR), str(WRITER_DIR)])
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-m", "qorhub_loop", "--scenario", scenario, "--out", str(out_dir)],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _run_log_cli(self, *args: str) -> subprocess.CompletedProcess:
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join(
            [str(LOOP_DIR), str(CHECKER_DIR), str(WRITER_DIR), str(CONTRACT_DIR)]
        )
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [sys.executable, "-m", "qorhub_loop", *args],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_imports_writer_and_checker_without_vendoring(self):
        pkg_files = {p.name for p in (LOOP_DIR / "qorhub_loop").iterdir() if p.is_file()}
        self.assertNotIn("writer.py", pkg_files)
        self.assertNotIn("checker.py", pkg_files)

    def test_out_dir_must_be_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            marker = out_dir / "existing.txt"
            marker.write_text("occupied\n", encoding="utf-8")
            rc = cli_main(["--scenario", "prefix", "--out", str(out_dir)])
            self.assertEqual(rc, 2)
            self.assertEqual(marker.read_text(encoding="utf-8"), "occupied\n")
            self.assertFalse((out_dir / "log.jsonl").exists())

            reg_file = out_dir / "not_a_dir.txt"
            reg_file.write_text("keep\n", encoding="utf-8")
            rc_file = cli_main(["--scenario", "prefix", "--out", str(reg_file)])
            self.assertEqual(rc_file, 2)
            self.assertEqual(reg_file.read_text(encoding="utf-8"), "keep\n")

    def test_run_scenario_refuses_occupied_dir_without_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            marker = out_dir / "existing.txt"
            marker.write_text("keep\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                run_scenario("prefix", out_dir, emit_stdout=False)
            self.assertEqual(marker.read_text(encoding="utf-8"), "keep\n")
            self.assertFalse((out_dir / "log.jsonl").exists())
            self.assertFalse((out_dir / "summary.json").exists())
            self.assertFalse((out_dir / "steps.jsonl").exists())

    def test_run_scenario_refuses_existing_regular_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            reg_file = Path(tmp) / "not_a_dir.txt"
            reg_file.write_text("unchanged\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                run_scenario("prefix", reg_file, emit_stdout=False)
            self.assertEqual(reg_file.read_text(encoding="utf-8"), "unchanged\n")

    def test_run_scenario_allows_empty_and_missing_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            empty_dir = base / "empty"
            empty_dir.mkdir()
            s_empty = run_scenario("prefix", empty_dir, emit_stdout=False)
            self.assertEqual(s_empty["checker_exit"], 12)
            self.assertEqual(s_empty["checker_verdict"], "INCOMPLETE")
            self.assertTrue((empty_dir / "log.jsonl").exists())
            self.assertTrue((empty_dir / "summary.json").exists())

            missing_nested = base / "missing" / "nested"
            s_missing = run_scenario("prefix", missing_nested, emit_stdout=False)
            self.assertEqual(s_missing["checker_exit"], 12)
            self.assertEqual(s_missing["log_head"], s_empty["log_head"])
            self.assertTrue((missing_nested / "log.jsonl").exists())
            self.assertTrue((missing_nested / "summary.json").exists())

    def test_dangling_link_refused_by_api_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            target = base / "gone-target"
            dangling = base / "dangling-out"
            try:
                os.symlink(target, dangling, target_is_directory=True)
            except OSError:
                target.mkdir()
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(dangling), str(target)],
                    check=True,
                    capture_output=True,
                )
                target.rmdir()

            with self.assertRaises(ValueError):
                run_scenario("prefix", dangling, emit_stdout=False)
            rc = cli_main(["--scenario", "prefix", "--out", str(dangling)])
            self.assertEqual(rc, 2)
            self.assertTrue(os.path.lexists(dangling))
            self.assertFalse(dangling.exists())

    def test_happy_scenario_steps_and_final_accept(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            proc = self._run_cli("happy", out_dir)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["scenario"], "happy")
            self.assertEqual(summary["checker_exit"], 0)
            self.assertEqual(summary["checker_verdict"], "ACCEPT")
            self.assertFalse(summary["writer_refused"])
            self.assertEqual(summary["log_relpath"], "log.jsonl")
            self.assertEqual(summary["last_entry_type"], "advance")

            entries = _read_jsonl(out_dir / "log.jsonl")
            steps = _read_jsonl(out_dir / "steps.jsonl")
            self.assertEqual(len(entries), 18)
            self.assertEqual(len(steps), 18)
            for s in steps[:-1]:
                self.assertEqual(s["checker_exit"], 12)
                self.assertEqual(s["checker_verdict"], "INCOMPLETE")
            self.assertEqual(steps[-1]["entry_type"], "advance")
            self.assertEqual(steps[-1]["checker_exit"], 0)
            self.assertEqual(steps[-1]["checker_verdict"], "ACCEPT")
            stdout_lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(stdout_lines), 18)

    def test_prefix_scenario_incomplete_exit_12(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            proc = self._run_cli("prefix", out_dir)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["checker_exit"], 12)
            self.assertEqual(summary["checker_verdict"], "INCOMPLETE")
            self.assertFalse(summary["writer_refused"])
            entries = _read_jsonl(out_dir / "log.jsonl")
            types = [e["entry_type"] for e in entries]
            self.assertIn("lease_grant", types)
            self.assertIn("build_commit", types)
            self.assertNotIn("advance", types)
            self.assertFalse((out_dir / "steps.jsonl").exists())

    def test_all_fail_closed_scenarios_refuse_or_hold_and_never_accept(self):
        fail_closed = [s for s in SCENARIOS if s not in ("happy", "prefix")]
        for scenario in fail_closed:
            with self.subTest(scenario=scenario):
                with tempfile.TemporaryDirectory() as tmp:
                    out_dir = Path(tmp)
                    proc = self._run_cli(scenario, out_dir)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
                    self.assertEqual(summary["scenario"], scenario)
                    self.assertNotEqual(summary["checker_exit"], 0)
                    self.assertIn(summary["checker_exit"], (10, 12, 20))
                    self.assertTrue(summary["writer_refused"])
                    if scenario == "tripwire-advance":
                        self.assertEqual(summary["checker_exit"], 10)
                    entries = _read_jsonl(out_dir / summary["log_relpath"])
                    self.assertNotEqual(entries[-1]["entry_type"], "advance")

    def test_log_mode_happy_log_cites_input_head_and_validates_hop(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src_dir = base / "src"
            hop_dir = base / "hop_out"
            src_summary = run_scenario("happy", src_dir, emit_stdout=False)
            log_path = src_dir / "log.jsonl"

            proc = self._run_log_cli("--log", str(log_path), "--out", str(hop_dir))
            self.assertEqual(proc.returncode, 0, proc.stderr)

            hop_raw = (hop_dir / "hop.json").read_bytes()
            hop = parse_canonical_jcs_bytes(hop_raw)
            validate_hop_body(hop)

            stdout_hop = parse_canonical_jcs_bytes(proc.stdout.strip().encode("utf-8"))
            self.assertEqual(stdout_hop, hop)

            self.assertEqual(hop["schema"], "qorhub.hop.v0")
            self.assertEqual(hop["package"], "qorhub-loop")
            self.assertEqual(hop["input_head"], src_summary["log_head"])
            self.assertEqual(hop["consumed_schema"], "qorhub.log.v0.5")
            self.assertEqual(hop["emitted_schema"], "qorhub.hop.v0")
            self.assertEqual(hop["byte_rule"], "jcs-strict-v1")
            self.assertEqual(hop["key_id_format"], "ed25519:<64-hex>")
            self.assertEqual(hop["exit_code"], 0)
            self.assertEqual(hop["verdict"], "ACCEPT")
            self.assertEqual(
                hop["vectors_digest"],
                "3b76c4e1647fde36b02d5bcf00af4435a60707ab243a91ff550051c204fc1110",
            )
            self.assertEqual(
                sha256_hex((hop_dir / "report.json").read_bytes()),
                hop["output_digest"],
            )

            summary = json.loads((hop_dir / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["mode"], "log")
            self.assertEqual(summary["input_head"], src_summary["log_head"])
            self.assertEqual(summary["checker_exit"], 0)
            self.assertEqual(summary["checker_verdict"], "ACCEPT")
            self.assertEqual(summary["hop"], hop)

    def test_log_mode_explicit_pin_and_commit_head_without_out_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp) / "src"
            src_summary = run_scenario("happy", src_dir, emit_stdout=False)
            log_path = src_dir / "log.jsonl"
            explicit_commit = "a1b2c3d4" * 5

            proc = self._run_log_cli(
                "--log",
                str(log_path),
                "--trust-root-pin",
                src_summary["trust_root_sha256"],
                "--commit-head",
                explicit_commit,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            hop = parse_canonical_jcs_bytes(proc.stdout.strip().encode("utf-8"))
            validate_hop_body(hop)
            self.assertEqual(hop["input_head"], src_summary["log_head"])
            self.assertEqual(hop["commit_head"], explicit_commit)
            self.assertEqual(hop["verdict"], "ACCEPT")

    def test_log_mode_incomplete_hold_and_tampered_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            prefix_dir = base / "prefix"
            prefix_summary = run_scenario("prefix", prefix_dir, emit_stdout=False)
            proc_prefix = self._run_log_cli("--log", str(prefix_dir / "log.jsonl"))
            self.assertEqual(proc_prefix.returncode, 12, proc_prefix.stderr)
            hop_prefix = parse_canonical_jcs_bytes(proc_prefix.stdout.strip().encode("utf-8"))
            validate_hop_body(hop_prefix)
            self.assertEqual(hop_prefix["input_head"], prefix_summary["log_head"])
            self.assertEqual(hop_prefix["exit_code"], 12)
            self.assertEqual(hop_prefix["verdict"], "INCOMPLETE")

            hold_dir = base / "hold"
            run_scenario("tripwire-advance", hold_dir, emit_stdout=False)
            proc_hold = self._run_log_cli("--log", str(hold_dir / "log.jsonl"))
            self.assertEqual(proc_hold.returncode, 10, proc_hold.stderr)
            hop_hold = parse_canonical_jcs_bytes(proc_hold.stdout.strip().encode("utf-8"))
            validate_hop_body(hop_hold)
            self.assertEqual(hop_hold["exit_code"], 10)
            self.assertEqual(hop_hold["verdict"], "HOLD")

            # Tamper a byte in the last line's signature of a happy log -> REJECT (20)
            happy_dir = base / "happy"
            run_scenario("happy", happy_dir, emit_stdout=False)
            tampered_log = base / "tampered.jsonl"
            lines = (happy_dir / "log.jsonl").read_bytes().splitlines(keepends=True)
            last_obj = json.loads(lines[-1].decode("utf-8"))
            last_obj["sig"] = ("f" if last_obj["sig"][0] != "f" else "0") + last_obj["sig"][1:]
            tampered_bytes = b"".join(lines[:-1]) + json.dumps(
                last_obj, separators=(",", ":"), sort_keys=True
            ).encode("utf-8") + b"\n"
            tampered_log.write_bytes(tampered_bytes)

            proc_tampered = self._run_log_cli("--log", str(tampered_log))
            self.assertEqual(proc_tampered.returncode, 20, proc_tampered.stderr)
            hop_tampered = parse_canonical_jcs_bytes(proc_tampered.stdout.strip().encode("utf-8"))
            validate_hop_body(hop_tampered)
            self.assertEqual(hop_tampered["exit_code"], 20)
            self.assertEqual(hop_tampered["verdict"], "REJECT")

            # Mismatched trust-root-pin also fails closed with REJECT (20)
            wrong_pin_summary = run_log(
                happy_dir / "log.jsonl",
                trust_root_pin="0" * 64,
                emit_stdout=False,
            )
            self.assertEqual(wrong_pin_summary["checker_exit"], 20)
            self.assertEqual(wrong_pin_summary["checker_verdict"], "REJECT")
            validate_hop_body(wrong_pin_summary["hop"])

    def test_log_mode_usage_errors_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            missing_log = base / "does-not-exist.jsonl"
            self.assertEqual(cli_main(["--log", str(missing_log)]), 2)

            src_dir = base / "src"
            run_scenario("prefix", src_dir, emit_stdout=False)
            good_log = src_dir / "log.jsonl"
            self.assertEqual(cli_main(["--log", str(good_log), "--trust-root-pin", "bad"]), 2)
            self.assertEqual(cli_main(["--log", str(good_log), "--commit-head", "bad"]), 2)
            self.assertEqual(cli_main(["--scenario", "prefix"]), 2)
            self.assertEqual(
                cli_main(["--scenario", "prefix", "--out", str(base / "s_out"), "--commit-head", "0" * 40]),
                2,
            )

            occupied = base / "occupied"
            occupied.mkdir()
            (occupied / "keep.txt").write_text("keep\n", encoding="utf-8")
            self.assertEqual(cli_main(["--log", str(good_log), "--out", str(occupied)]), 2)
            self.assertFalse((occupied / "hop.json").exists())

    def test_log_mode_v06_repo_root_accepts_and_omitting_stays_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo, log_path, root_sha, commit_head = _build_v06_repo_and_log(base)

            # 1) --repo-root <valid_repo> -> exit 0 (ACCEPT) and valid qorhub.hop.v0
            hop_dir = base / "hop_accept"
            proc_ok = self._run_log_cli(
                "--log",
                str(log_path),
                "--trust-root-pin",
                root_sha,
                "--repo-root",
                str(repo),
                "--out",
                str(hop_dir),
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            hop_ok = parse_canonical_jcs_bytes((hop_dir / "hop.json").read_bytes())
            validate_hop_body(hop_ok)
            self.assertEqual(hop_ok["consumed_schema"], "qorhub.log.v0.6")
            self.assertEqual(hop_ok["commit_head"], commit_head)
            self.assertEqual(hop_ok["exit_code"], 0)
            self.assertEqual(hop_ok["verdict"], "ACCEPT")

            # 2) Without --repo-root (even when cwd IS <valid_repo>) -> stays PARTIAL (exit 11)
            env = os.environ.copy()
            env["PYTHONPATH"] = os.pathsep.join(
                [str(LOOP_DIR), str(CHECKER_DIR), str(WRITER_DIR), str(CONTRACT_DIR)]
            )
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            proc_no_root = subprocess.run(
                [sys.executable, "-m", "qorhub_loop", "--log", str(log_path), "--trust-root-pin", root_sha],
                cwd=str(repo),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_no_root.returncode, 11, proc_no_root.stderr)
            hop_partial = parse_canonical_jcs_bytes(proc_no_root.stdout.strip().encode("utf-8"))
            validate_hop_body(hop_partial)
            self.assertEqual(hop_partial["exit_code"], 11)
            self.assertEqual(hop_partial["verdict"], "PARTIAL")

            no_root_api = run_log(log_path, trust_root_pin=root_sha, emit_stdout=False)
            self.assertEqual(no_root_api["checker_exit"], 11)
            self.assertEqual(no_root_api["checker_verdict"], "PARTIAL")

            # 3) Wrong --repo-root (empty or altered repo) -> does NOT return ACCEPT
            wrong_repo = base / "wrong_repo"
            wrong_pkg = wrong_repo / "ideas" / "pkg-alpha"
            wrong_pkg.mkdir(parents=True)
            (wrong_pkg / "mod.py").write_bytes(b"VALUE = 999\n")
            (wrong_pkg / "contract.json").write_bytes((repo / "ideas" / "pkg-alpha" / "contract.json").read_bytes())
            _git_run(wrong_repo, "init", "-q", "-b", "main")
            _git_run(wrong_repo, "config", "core.autocrlf", "false")
            _git_run(wrong_repo, "add", ".")
            _git_run(wrong_repo, "commit", "-q", "-m", "wrong repo")

            proc_wrong = self._run_log_cli(
                "--log",
                str(log_path),
                "--trust-root-pin",
                root_sha,
                "--repo-root",
                str(wrong_repo),
            )
            self.assertNotEqual(proc_wrong.returncode, 0)
            hop_wrong = parse_canonical_jcs_bytes(proc_wrong.stdout.strip().encode("utf-8"))
            validate_hop_body(hop_wrong)
            self.assertIn(hop_wrong["verdict"], ("PARTIAL", "REJECT"))

            # 4) Non-existent --repo-root -> exit 2 (and ValueError from API)
            missing_repo = base / "no-such-repo"
            proc_missing = self._run_log_cli(
                "--log",
                str(log_path),
                "--repo-root",
                str(missing_repo),
            )
            self.assertEqual(proc_missing.returncode, 2)
            with self.assertRaises(ValueError):
                run_log(log_path, repo_root=missing_repo, emit_stdout=False)

            # 5) --repo-root alongside --scenario -> exit 2
            self.assertEqual(
                cli_main(["--scenario", "prefix", "--out", str(base / "scen_out"), "--repo-root", str(repo)]),
                2,
            )

    def test_contract_json_matches_live_tree_vectors_and_hygiene(self):
        import re

        digest = run_vectors()["vectors_digest"]
        contract = load_and_validate_contract(
            LOOP_DIR / "contract.json",
            canonical_only=True,
            verify_tree_sha=True,
            expected_vectors_digest=digest,
        )
        self.assertEqual(contract["package"], "qorhub-loop")

        banned_patterns = (
            re.compile(r"\b" + "prove" + r"n\b", re.IGNORECASE),
            re.compile(r"\b" + "prove" + r"s\b", re.IGNORECASE),
            re.compile("anti" + "-cheat", re.IGNORECASE),
            re.compile("verified" + r"\s+" + "skill", re.IGNORECASE),
            re.compile(r"\b" + "attest" + r"ed\b", re.IGNORECASE),
            re.compile(r"\b" + "attest" + r"ation\b", re.IGNORECASE),
            re.compile(r"\b" + "nov" + r"el\b", re.IGNORECASE),
            re.compile(r"\b" + "fir" + r"st\b", re.IGNORECASE),
            re.compile(r"\b" + "so" + r"ny\b", re.IGNORECASE),
            re.compile(r"\b" + "e" + r"a\b", re.IGNORECASE),
            re.compile(r"\b" + "acti" + r"vision\b", re.IGNORECASE),
        )
        for path in sorted(LOOP_DIR.rglob("*")):
            if path.is_dir() or "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR byte found in {path.relative_to(LOOP_DIR)}")
            text = raw.decode("utf-8")
            for pat in banned_patterns:
                m = pat.search(text)
                self.assertIsNone(
                    m,
                    f"banned pattern {pat.pattern!r} matched {m.group(0)!r} in {path.relative_to(LOOP_DIR)}"
                    if m
                    else "",
                )


if __name__ == "__main__":
    unittest.main()
