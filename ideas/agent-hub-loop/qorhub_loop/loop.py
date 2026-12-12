"""One-task shadow loop driving qorhub_write and qorhub_replay on EXAMPLE-ONLY fixtures."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from qorhub_replay.checker import check_log_bytes, parse_trust_root_pin
from qorhub_replay.strict_json import jcs_bytes as replay_jcs_bytes
from qorhub_replay.strict_json import parse_strict_json_bytes
from qorhub_write.writer import ConfirmPinError, WriterError, append_entry

SCENARIOS = (
    "happy",
    "prefix",
    "no-approval",
    "wrong-commit-approval",
    "self-review",
    "stale-lease",
    "tripwire-advance",
    "gate-hold-advance",
)

# Canonical base64url placeholder matching ideas/agent-hub-writer/tests/writer_test_support.py.
CANON_CREDENTIAL_ID = "EXAMPLE-CRED-w"
PACKAGE_ROOT = Path(__file__).resolve().parent.parent
CONTRACT_PATH = PACKAGE_ROOT / "contract.json"


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _import_qorhub_contract():
    try:
        import qorhub_contract  # noqa: F401
    except ImportError:
        contract_dir = str(_repo_root() / "ideas" / "agent-hub-contract")
        if contract_dir not in sys.path:
            sys.path.append(contract_dir)
    from qorhub_contract.constants import (
        BYTE_RULE_ID,
        COMMIT_HEAD_RE,
        HOP_SCHEMA,
        KEY_ID_FORMAT,
    )
    from qorhub_contract.schema import (
        load_and_validate_contract,
        map_exit_code,
        validate_hop_body,
    )
    from qorhub_contract.strict_jcs import jcs_bytes, jcs_dumps, sha256_hex
    from qorhub_contract.vectors import run_vectors

    return {
        "BYTE_RULE_ID": BYTE_RULE_ID,
        "COMMIT_HEAD_RE": COMMIT_HEAD_RE,
        "HOP_SCHEMA": HOP_SCHEMA,
        "KEY_ID_FORMAT": KEY_ID_FORMAT,
        "load_and_validate_contract": load_and_validate_contract,
        "map_exit_code": map_exit_code,
        "validate_hop_body": validate_hop_body,
        "jcs_bytes": jcs_bytes,
        "jcs_dumps": jcs_dumps,
        "sha256_hex": sha256_hex,
        "run_vectors": run_vectors,
    }


def _load_v04_examples():
    mod_path = _repo_root() / "ideas" / "agent-hub-v0.4" / "check_examples.py"
    spec = importlib.util.spec_from_file_location("qorhub_v04_examples", mod_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load v0.4 examples module at {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ExampleKeyProvider:
    """EXAMPLE-ONLY test key provider backed by ideas/agent-hub-v0.4 public test vectors."""

    def __init__(self, ce_mod):
        self._ce = ce_mod

    def key_id(self, role: str) -> str:
        return self._ce.key_id(role)

    def sign(self, role: str, message: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(self._ce.seed(role)).sign(message)


def _canonical_body(entry_type: str, body: dict) -> dict:
    out = copy.deepcopy(body)
    if entry_type == "trust_root":
        out["owner_credentials"][0]["credential_id"] = CANON_CREDENTIAL_ID
    elif entry_type == "approval":
        out["webauthn"]["credential_id"] = CANON_CREDENTIAL_ID
    return out


def _read_canonical_entries(log_path: Path) -> list[dict]:
    if not log_path.exists():
        return []
    raw = log_path.read_bytes()
    if not raw:
        return []
    return [parse_strict_json_bytes(line) for line in raw[:-1].split(b"\n") if line]


def _append_checked(
    log_path: Path,
    *,
    ce,
    provider: ExampleKeyProvider,
    role: str,
    entry_type: str,
    lease_id: str | None,
    ts_ms: int,
    body: dict,
    attempts: dict[tuple[str, str | None], int],
    head: str | None,
    pin: str | None,
) -> tuple[str, str, dict]:
    key = (entry_type, lease_id)
    attempts[key] = attempts.get(key, 0) + 1
    idem = ce.idem(ce.T, entry_type, lease_id, attempts[key])
    if entry_type == "trust_root":
        try:
            append_entry(
                log_path,
                role=role,
                entry_type=entry_type,
                task_id=ce.T,
                body=body,
                key_provider=provider,
                ts_ms=ts_ms,
                idempotency_key=idem,
                lease_id=lease_id,
                allow_example_keys=True,
            )
        except ConfirmPinError as exc:
            pin = exc.candidate_pin
        res = append_entry(
            log_path,
            role=role,
            entry_type=entry_type,
            task_id=ce.T,
            body=body,
            key_provider=provider,
            ts_ms=ts_ms,
            idempotency_key=idem,
            lease_id=lease_id,
            confirm_pin=pin,
            allow_example_keys=True,
        )
        return res["pin"], res["head"], res

    res = append_entry(
        log_path,
        role=role,
        entry_type=entry_type,
        task_id=ce.T,
        body=body,
        key_provider=provider,
        ts_ms=ts_ms,
        idempotency_key=idem,
        lease_id=lease_id,
        require_head=head,
        allow_example_keys=True,
    )
    return pin, res["head"], res


def _scenario_specs(ce, scenario: str) -> list[tuple]:
    sp = ce.specs()

    def idx(entry_type: str, n: int = 0) -> int:
        return [i for i, item in enumerate(sp) if item[0] == entry_type][n]

    if scenario == "happy":
        return sp

    if scenario == "prefix":
        # Stop right after builder claim (lease_grant) and build_commit (seq 0..5).
        return sp[: idx("build_commit") + 1]

    if scenario == "no-approval":
        # Walk through gate_decision, skip approval, attempt advance pointing to non-existent approval seq.
        pre = sp[: idx("approval")]
        adv_role = sp[idx("advance")][1]
        adv_lease = sp[idx("advance")][2]
        adv_ts = sp[idx("advance")][3]
        return pre + [
            (
                "advance",
                adv_role,
                adv_lease,
                adv_ts,
                lambda _E: {
                    "approval_seq": 99,
                    "target_ref": ce.REF,
                    "target_head_before": ce.BASE,
                    "merged_commit": ce.BUILD,
                    "method": "FAST_FORWARD",
                },
            )
        ]

    if scenario == "wrong-commit-approval":
        # Bind approval to the base run instead of the latest BUILD run.
        i = idx("approval")
        et, role, lease, ts_ms, _fn = sp[i]
        sp[i] = (
            et,
            role,
            lease,
            ts_ms,
            lambda E: ce.approval_body(
                ce.approval_fields(
                    E,
                    tests_run_entry_sha256=ce.entry_sha(
                        ce.last(E, "tests_run", target="BASE_WITH_STUB")
                    ),
                )
            ),
        )
        return sp[: i + 1]

    if scenario == "self-review":
        # Reviewer belongs to VENDOR_A (same vendor as SPEC-A) on review_commit, violating reviewer_rule.
        i_lg = idx("lease_grant", 1)
        et_l, role_l, lease_l, ts_l, fn_l = sp[i_lg]
        sp[i_lg] = (
            et_l,
            role_l,
            lease_l,
            ts_l,
            lambda E, fn=fn_l: {**fn(E), "holder_role": "REVIEWER-A"},
        )
        i_rc = idx("review_commit")
        et_r, _role_r, lease_r, ts_r, fn_r = sp[i_rc]
        sp[i_rc] = (
            et_r,
            "REVIEWER-A",
            lease_r,
            ts_r,
            lambda E, fn=fn_r: {**fn(E), "reviewer_vendor": "VENDOR_A"},
        )
        return sp[: i_rc + 1]

    if scenario == "stale-lease":
        # Move build_commit ts_ms past the builder lease expires_at_ms (1795954060000).
        i_bc = idx("build_commit")
        et_b, role_b, lease_b, _ts_b, fn_b = sp[i_bc]
        sp[i_bc] = (et_b, role_b, lease_b, 1795954060001, fn_b)
        return sp[: i_bc + 1]

    if scenario == "tripwire-advance":
        # Walk through approval, append a log-wide tripwire, then attempt ordinary advance.
        i_adv = idx("advance")
        pre = sp[:i_adv]
        pre.append(
            (
                "tripwire",
                "RUNNER",
                None,
                1795953610000,
                lambda _E: {
                    "kind": "CANARY",
                    "detail_code": "EXAMPLE_CANARY",
                    "related_seq": None,
                },
            )
        )
        et_a, role_a, lease_a, ts_a, fn_a = sp[i_adv]
        return pre + [(et_a, role_a, lease_a, ts_a, fn_a)]

    if scenario == "gate-hold-advance":
        # Emit gate_decision with decision=HOLD, then attempt approval.
        i_gd = idx("gate_decision")
        et_g, role_g, lease_g, ts_g, fn_g = sp[i_gd]
        sp[i_gd] = (
            et_g,
            role_g,
            lease_g,
            ts_g,
            lambda E, fn=fn_g: {**fn(E), "decision": "HOLD", "needs_approval": False},
        )
        return sp[: idx("approval") + 1]

    raise ValueError(f"unknown scenario: {scenario}")


def _run_checker(log_path: Path, pin: str) -> tuple[dict, int]:
    return check_log_bytes(
        log_path.read_bytes(),
        trust_root_pin=pin,
        mode="v0.5-canonical",
        optional_checks="none",
    )


def validate_empty_out_dir(out_dir: Path | str, *, create: bool = True) -> Path:
    """Validate that out_dir is either missing or an empty directory.

    Refuses with ValueError and performs no writes when out_dir exists as a
    non-directory or as a non-empty directory. When create=True and out_dir
    does not exist yet, creates it (including missing parent directories).
    """
    path = Path(out_dir)
    if os.path.lexists(path):
        if not path.exists():
            raise ValueError(f"--out exists as a dangling link: {path}")
        if not path.is_dir():
            raise ValueError(f"--out exists and is not a directory: {path}")
        if any(path.iterdir()):
            raise ValueError(f"--out must be an empty directory: {path}")
    elif create:
        path.mkdir(parents=True, exist_ok=True)
    return path


def run_scenario(scenario: str, out_dir: Path | str, *, emit_stdout: bool = True) -> dict:
    """Execute one named shadow-loop scenario inside empty out_dir and return summary dict.

    Enforces the same empty-directory invariant as the CLI: raises ValueError with
    zero writes if out_dir exists as a non-directory or non-empty directory, and
    creates out_dir if missing.
    """
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}; expected one of {SCENARIOS}")

    out_dir = validate_empty_out_dir(out_dir, create=True)

    ce = _load_v04_examples()
    provider = ExampleKeyProvider(ce)
    specs = _scenario_specs(ce, scenario)

    log_path = out_dir / "log.jsonl"
    summary_path = out_dir / "summary.json"
    steps_path = out_dir / "steps.jsonl"

    attempts: dict[tuple[str, str | None], int] = {}
    pin: str | None = None
    head: str | None = None
    writer_refused = False
    refusal_reason: str | None = None
    steps: list[dict] = []

    for entry_type, role, lease_id, ts_ms, body_fn in specs:
        entries = _read_canonical_entries(log_path)
        body = _canonical_body(entry_type, body_fn(entries))
        try:
            pin, head, res = _append_checked(
                log_path,
                ce=ce,
                provider=provider,
                role=role,
                entry_type=entry_type,
                lease_id=lease_id,
                ts_ms=ts_ms,
                body=body,
                attempts=attempts,
                head=head,
                pin=pin,
            )
        except WriterError as exc:
            writer_refused = True
            refusal_reason = str(exc)
            if emit_stdout:
                print(
                    f"REFUSED scenario={scenario} entry_type={entry_type} "
                    f"exit={exc.exit_code} reason={exc}"
                )
            break

        if scenario == "happy":
            assert pin is not None
            rep, exit_code = _run_checker(log_path, pin)
            step = {
                "seq": res["seq"],
                "entry_type": entry_type,
                "checker_exit": exit_code,
                "checker_verdict": rep["verdict"],
            }
            steps.append(step)
            if emit_stdout:
                print(json.dumps(step, separators=(",", ":"), sort_keys=True))

    if pin is None:
        raise RuntimeError("trust root was never initialized")

    final_report, final_exit = _run_checker(log_path, pin)
    log_entries = _read_canonical_entries(log_path)
    last_entry_type = log_entries[-1]["entry_type"] if log_entries else None

    if scenario == "happy":
        steps_lines = "".join(
            json.dumps(step, separators=(",", ":"), sort_keys=True) + "\n" for step in steps
        )
        steps_path.write_bytes(steps_lines.encode("utf-8"))

    summary = {
        "scenario": scenario,
        "task_id": ce.T,
        "checker_exit": final_exit,
        "checker_verdict": final_report["verdict"],
        "writer_refused": writer_refused,
        "refusal_reason": refusal_reason,
        "entry_count": len(log_entries),
        "last_entry_type": last_entry_type,
        "log_head": head,
        "trust_root_sha256": hashlib.sha256(
            log_path.read_bytes().split(b"\n", 1)[0]
        ).hexdigest(),
        "log_relpath": "log.jsonl",
        "steps_relpath": "steps.jsonl" if scenario == "happy" else None,
        "task_codes": [t["codes"] for t in final_report.get("tasks", [])],
    }
    summary_path.write_bytes(
        (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode("utf-8")
    )
    if emit_stdout and scenario != "happy":
        print(
            f"SUMMARY scenario={scenario} checker_exit={final_exit} "
            f"verdict={final_report['verdict']} writer_refused={writer_refused}"
        )
    return summary


def _extract_pin_and_mode(raw_bytes: bytes) -> tuple[str | None, str, str | None]:
    if not raw_bytes:
        return None, "v0.5-canonical", None
    first_line = raw_bytes.split(b"\n", 1)[0]
    if not first_line or b"\r" in first_line:
        return None, "v0.5-canonical", None
    try:
        entry0 = parse_strict_json_bytes(first_line)
    except Exception:
        return None, "v0.5-canonical", None
    if not isinstance(entry0, dict):
        return None, "v0.5-canonical", None
    sv = entry0.get("schema_version")
    schema_ver = sv if isinstance(sv, str) else None
    mode = "v0.4-compat" if schema_ver == "qorhub.log.v0.4" else "v0.5-canonical"
    if entry0.get("seq") == 0 and entry0.get("entry_type") == "trust_root":
        try:
            pin = hashlib.sha256(replay_jcs_bytes(entry0)).hexdigest()
            return pin, mode, schema_ver
        except Exception:
            return None, mode, schema_ver
    return None, mode, schema_ver


def _extract_commit_head(
    raw_bytes: bytes,
    commit_head: str | None,
    *,
    repo_root: Path,
    commit_head_re,
) -> str:
    if commit_head is not None:
        if not isinstance(commit_head, str) or not commit_head_re.fullmatch(commit_head):
            raise ValueError("--commit-head must be 40 lowercase hex characters")
        return commit_head

    pin_commit: str | None = None
    adv_commit: str | None = None
    app_commit: str | None = None
    build_commit: str | None = None

    for raw_line in raw_bytes.split(b"\n"):
        if not raw_line or b"\r" in raw_line:
            continue
        try:
            entry = parse_strict_json_bytes(raw_line)
        except Exception:
            continue
        if not isinstance(entry, dict):
            continue
        et = entry.get("entry_type")
        body = entry.get("body")
        if not isinstance(body, dict):
            continue
        if et == "contract_pin":
            fields = body.get("fields")
            if isinstance(fields, dict):
                cand = fields.get("commit_head")
                if isinstance(cand, str) and commit_head_re.fullmatch(cand):
                    pin_commit = cand
        elif et == "advance":
            cand = body.get("merged_commit")
            if isinstance(cand, str) and commit_head_re.fullmatch(cand):
                adv_commit = cand
        elif et == "approval":
            fields = body.get("fields")
            if isinstance(fields, dict):
                cand = fields.get("commit")
                if isinstance(cand, str) and commit_head_re.fullmatch(cand):
                    app_commit = cand
        elif et == "build_commit":
            cand = body.get("commit")
            if isinstance(cand, str) and commit_head_re.fullmatch(cand):
                build_commit = cand

    for candidate in (pin_commit, adv_commit, app_commit, build_commit):
        if candidate is not None:
            return candidate

    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            head = proc.stdout.strip()
            if commit_head_re.fullmatch(head):
                return head
    except OSError:
        pass
    return "0" * 40


def run_log(
    log_path: Path | str,
    out_dir: Path | str | None = None,
    *,
    trust_root_pin: str | None = None,
    commit_head: str | None = None,
    repo_root: Path | str | None = None,
    emit_stdout: bool = True,
) -> dict:
    """Replay-check an existing hub log and emit a qorhub.hop.v0 hop record."""
    log_file = Path(log_path)
    if not log_file.exists() or not log_file.is_file():
        raise ValueError(f"--log must point to an existing file: {log_file}")

    resolved_repo_root: Path | None = None
    if repo_root is not None:
        raw_rr = os.fspath(repo_root)
        if not raw_rr:
            raise ValueError("--repo-root must be a non-empty directory path")
        rr = Path(raw_rr)
        if not rr.exists() or not rr.is_dir():
            raise ValueError(f"--repo-root must point to an existing directory: {rr}")
        resolved_repo_root = rr

    out_path: Path | None = None
    if out_dir is not None:
        out_path = validate_empty_out_dir(out_dir, create=False)

    if trust_root_pin is not None:
        trust_root_pin = parse_trust_root_pin(trust_root_pin)

    qc = _import_qorhub_contract()
    raw_bytes = log_file.read_bytes()
    resolved_commit_head = _extract_commit_head(
        raw_bytes,
        commit_head,
        repo_root=resolved_repo_root if resolved_repo_root is not None else _repo_root(),
        commit_head_re=qc["COMMIT_HEAD_RE"],
    )

    auto_pin, mode, log_schema_version = _extract_pin_and_mode(raw_bytes)
    effective_pin = trust_root_pin if trust_root_pin is not None else (auto_pin or ("0" * 64))

    vec_info = qc["run_vectors"]()
    contract = qc["load_and_validate_contract"](
        CONTRACT_PATH,
        canonical_only=True,
        verify_tree_sha=False,
        expected_vectors_digest=vec_info["vectors_digest"],
    )
    contract_sha256 = qc["sha256_hex"](CONTRACT_PATH.read_bytes())

    try:
        report, checker_exit = check_log_bytes(
            raw_bytes,
            trust_root_pin=effective_pin,
            mode=mode,
            optional_checks="none",
            repo_root=resolved_repo_root,
        )
    except Exception as exc:  # noqa: BLE001 - fail closed
        report = {
            "verdict": "ERROR",
            "exit_code": 3,
            "log_head": None,
            "reject": {"seq": 0, "code": type(exc).__name__, "field_path": ""},
            "tasks": [],
        }
        checker_exit = 3

    log_head = report.get("log_head")
    if (
        isinstance(log_head, dict)
        and isinstance(log_head.get("seq"), int)
        and not isinstance(log_head.get("seq"), bool)
        and isinstance(log_head.get("sha256"), str)
    ):
        input_head = f"{log_head['seq']}:{log_head['sha256']}"
    else:
        input_head = "0:" + ("0" * 64)

    output_bytes = qc["jcs_bytes"](report)
    output_digest = qc["sha256_hex"](output_bytes)
    verdict = qc["map_exit_code"](contract, checker_exit)
    consumed_schema = log_schema_version if log_schema_version in contract["consumes"] else None

    hop_body = {
        "schema": qc["HOP_SCHEMA"],
        "package": contract["package"],
        "contract_sha256": contract_sha256,
        "input_head": input_head,
        "commit_head": resolved_commit_head,
        "consumed_schema": consumed_schema,
        "emitted_schema": qc["HOP_SCHEMA"],
        "byte_rule": qc["BYTE_RULE_ID"],
        "key_id_format": qc["KEY_ID_FORMAT"],
        "output_digest": output_digest,
        "exit_code": checker_exit,
        "verdict": verdict,
        "vectors_digest": vec_info["vectors_digest"],
    }
    qc["validate_hop_body"](hop_body)

    summary = {
        "mode": "log",
        "checker_exit": checker_exit,
        "checker_verdict": verdict,
        "input_head": input_head,
        "commit_head": resolved_commit_head,
        "trust_root_pin": effective_pin,
        "log_sha256": qc["sha256_hex"](raw_bytes),
        "output_digest": output_digest,
        "hop": hop_body,
        "hop_relpath": "hop.json" if out_path is not None else None,
        "report_relpath": "report.json" if out_path is not None else None,
        "task_codes": [t["codes"] for t in report.get("tasks", [])],
        "reject": report.get("reject"),
    }

    if out_path is not None:
        out_path = validate_empty_out_dir(out_path, create=True)
        (out_path / "hop.json").write_bytes(qc["jcs_bytes"](hop_body))
        (out_path / "report.json").write_bytes(output_bytes)
        (out_path / "summary.json").write_bytes(
            (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode("utf-8")
        )

    if emit_stdout:
        print(qc["jcs_dumps"](hop_body))

    return summary

