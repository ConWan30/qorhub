"""Offline replay checker engine implementing design v1.1 + v1.2 §19."""

from __future__ import annotations

import copy
import re
from pathlib import Path

from .crypto import (
    ed25519_precheck_pub,
    ed25519_verify_runtime,
    verify_webauthn_assertion,
)
from .registry import (
    ALLOWED_ROLE_CLASSES,
    BLAST_KEYS,
    CHECKER_NAME,
    CHECKER_VERSION,
    END_STATE_CODES,
    KNOWN_BLAST_RULES,
    KNOWN_FP_VERSIONS,
    KNOWN_GATE_RULES,
    KNOWN_ROLE_RULES,
    LEASED_ENTRY_TYPES,
    LEGACY_SCHEMAS,
    MAX_ENTRIES,
    MAX_LINE_BYTES,
    MODES,
    PINNED_CAPS,
    RULE_REGISTRY,
    RULE_SET_VERSION,
    SUPPORTED_SCHEMAS,
    V06_ALLOWED_ROLE_CLASSES,
    ZERO_HASH,
    compute_blast_violations,
)
from .schema import V04_SCHEMA, validate_schema
from .strict_json import (
    StrictJsonError,
    decode_b64u_strict,
    jcs_bytes,
    parse_strict_json_bytes,
    sha256_hex,
)

_PIN_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HW_RE = re.compile(r"\A([0-9]+):([0-9a-f]{64})\Z")


def _is_pass_verdict(verdict: object) -> bool:
    return type(verdict) is str and verdict == "ACCEPT"


def parse_trust_root_pin(pin: str) -> str:
    """Validate 64 lowercase hex sha256 trust-root pin."""
    if not isinstance(pin, str) or not _PIN_RE.fullmatch(pin):
        raise ValueError("trust-root pin must be 64 lowercase hex characters")
    return pin


def parse_high_water(hw: str | None) -> tuple[int, str] | None:
    """Parse optional 'seq:sha256' high-water head."""
    if hw is None:
        return None
    m = _HW_RE.fullmatch(hw)
    if not m:
        raise ValueError("high-water head must match '<nonneg_int>:<64_hex>'")
    return (int(m.group(1)), m.group(2))


def format_report_jcs(report: dict) -> bytes:
    """Serialize report dict as RFC 8785 JCS UTF-8 bytes."""
    return jcs_bytes(report)


def _add_hold(
    task_holds: dict[str, list[tuple[int, str, str, str]]],
    task_id: str,
    seq: int,
    entry_type: str,
    code: str,
    field_path: str = "",
) -> None:
    task_holds.setdefault(task_id, []).append((seq, entry_type, code, field_path))


def check_log_bytes(
    log_bytes: bytes,
    *,
    trust_root_pin: str,
    mode: str = "v0.4-compat",
    high_water: tuple[int, str] | None = None,
    optional_checks: str = "default",
    allow_legacy_schema: bool = False,
    repo_root: str | Path | None = None,
    package_paths: dict[str, str | Path] | None = None,
    tree_manifests: dict[str, str] | None = None,
    contracts: dict[str, dict | str | Path] | None = None,
    expected_vectors_digest: str | None = None,
    check_tree_sha: bool | None = None,
    output_digests: dict[int | str, str | bytes] | None = None,
) -> tuple[dict, int]:
    """Replay-check a QorHub JSONL log and return (report_dict, exit_code)."""
    pin = parse_trust_root_pin(trust_root_pin)
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    if optional_checks not in ("default", "none"):
        raise ValueError("optional_checks must be 'default' or 'none'")

    inputs_sha256 = {
        "log": sha256_hex(log_bytes),
        "trust_root_pin": sha256_hex(pin.encode("ascii")),
        "high_water_head": sha256_hex(f"{high_water[0]}:{high_water[1]}".encode("ascii"))
        if high_water is not None
        else None,
        "git_objects": None,
        "fingerprinter_bundle": None,
    }

    rule_registry_sha = sha256_hex(jcs_bytes(RULE_REGISTRY))

    # Split lines strictly on LF while preserving exact CR detection line number.
    if log_bytes == b"":
        raw_lines: list[bytes] = []
    else:
        if log_bytes.endswith(b"\n"):
            raw_lines = log_bytes[:-1].split(b"\n")
        else:
            raw_lines = log_bytes.split(b"\n")

    # ---------------- Pass 1: L1 -> L1b -> L3 -> L2 per line ----------------
    trusted: list[dict] = []
    trusted_shas: list[str] = []
    root_body: dict | None = None
    role_map: dict[str, dict] = {}
    root_sha: str | None = None
    expected_schema: str | None = None

    first_bad_seq: int | None = None
    reject_info: dict | None = None

    schema_versions_seen: set[str] = set()
    role_rules_seen: set[str] = set()
    blast_rules_seen: set[str] = set()
    gate_rules_seen: set[str] = set()
    fp_versions_seen: set[str] = set()
    seen_contract_pin = False

    def _reject(seq_idx: int, code: str, field_path: str = "") -> None:
        nonlocal first_bad_seq, reject_info
        first_bad_seq = seq_idx
        reject_info = {"seq": seq_idx, "code": code, "field_path": field_path}

    if not raw_lines:
        _reject(0, "NO_TRUST_ROOT", "")
    else:
        for i, raw_line in enumerate(raw_lines):
            if i >= MAX_ENTRIES:
                _reject(i, "ENTRIES_EXCEEDED", "")
                break
            if b"\r" in raw_line:
                _reject(i, "CR_IN_LOG", "")
                break
            if len(raw_line) > MAX_LINE_BYTES:
                _reject(i, "LINE_TOO_LONG", "")
                break

            # L1: strict JSON parse + JCS canonical form.
            try:
                entry = parse_strict_json_bytes(raw_line)
            except StrictJsonError as exc:
                _reject(i, exc.code, exc.field_path)
                break

            if not isinstance(entry, dict):
                _reject(i, "SCHEMA_ERROR", "")
                break

            # L1b: schema version floor & homogeneity, then JSON Schema subset.
            sv = entry.get("schema_version")
            if not isinstance(sv, str):
                _reject(i, "SCHEMA_ERROR", "/schema_version")
                break
            schema_versions_seen.add(sv)
            if sv in LEGACY_SCHEMAS:
                _reject(i, "SCHEMA_BELOW_FLOOR", "/schema_version")
                break
            if sv not in SUPPORTED_SCHEMAS:
                _reject(i, "UNKNOWN_SCHEMA_VERSION", "/schema_version")
                break
            if expected_schema is None:
                expected_schema = sv
            elif sv != expected_schema:
                _reject(i, "SCHEMA_VERSION_MIXED", "/schema_version")
                break

            if sv == "qorhub.log.v0.5" and mode == "v0.4-compat":
                _reject(i, "NON_CANONICAL_LINE", "/schema_version")
                break

            jcs_b = jcs_bytes(entry)
            if (
                mode in ("v0.5-canonical", "v0.6-canonical")
                or sv in ("qorhub.log.v0.5", "qorhub.log.v0.6")
            ) and raw_line != jcs_b:
                _reject(i, "NON_CANONICAL_LINE", "")
                break

            et = entry.get("entry_type")
            role_table = V06_ALLOWED_ROLE_CLASSES if sv == "qorhub.log.v0.6" else ALLOWED_ROLE_CLASSES
            if isinstance(et, str) and et not in role_table and et != "trust_root":
                _reject(i, "UNKNOWN_ENTRY_TYPE", "/entry_type")
                break

            if sv == "qorhub.log.v0.6" and et in ("contract_pin", "hop"):
                if i == 0:
                    _reject(0, "NO_TRUST_ROOT", "/entry_type")
                    break
                if entry.get("seq") != i:
                    _reject(i, "SEQ_GAP", "/seq")
                    break
                assert root_body is not None
                from .interface_gate import validate_v06_entry_syntax

                v06_err = validate_v06_entry_syntax(
                    entry, root_body, seen_contract_pin=seen_contract_pin
                )
                if v06_err is not None:
                    _reject(i, v06_err[0], v06_err[1])
                    break
                if et == "contract_pin":
                    seen_contract_pin = True
            else:
                schema_node = copy.deepcopy(V04_SCHEMA)
                schema_node["properties"]["schema_version"]["const"] = sv
                schema_errs = validate_schema(entry, schema_node, schema_node)
                if schema_errs:
                    _reject(i, "SCHEMA_ERROR", schema_errs[0][0])
                    break

            # L3: seq, prev_hash, ts_ms monotone, trust_root pin & key membership.
            if entry["seq"] != i:
                _reject(i, "SEQ_GAP", "/seq")
                break

            entry_hash = sha256_hex(jcs_b)

            if i == 0:
                if entry["entry_type"] != "trust_root":
                    _reject(0, "NO_TRUST_ROOT", "/entry_type")
                    break
                if entry["prev_hash"] != ZERO_HASH:
                    _reject(0, "PREV_HASH_MISMATCH", "/prev_hash")
                    break
                if entry_hash != pin:
                    _reject(0, "TRUST_ROOT_NOT_PINNED", "")
                    break

                rb = entry["body"]
                role_rules_seen.add(rb["rules_version"])
                # Pre-check every Ed25519 role key & Ed25519 owner credential in trust_root.
                bad_root_key = None
                for idx_r, r in enumerate(rb["roles"]):
                    pub = bytes.fromhex(r["key_id"][8:])
                    if not ed25519_precheck_pub(pub):
                        bad_root_key = f"/body/roles/{idx_r}/key_id"
                        break
                if bad_root_key is None:
                    for idx_c, c in enumerate(rb["owner_credentials"]):
                        if c["alg"] == -8:
                            try:
                                c_pub = decode_b64u_strict(c["public_key"])
                            except ValueError:
                                bad_root_key = f"/body/owner_credentials/{idx_c}/public_key"
                                break
                            if not ed25519_precheck_pub(c_pub):
                                bad_root_key = f"/body/owner_credentials/{idx_c}/public_key"
                                break
                if bad_root_key is not None:
                    _reject(0, "BAD_TRUST_ROOT_KEY", bad_root_key)
                    break

                root_body = rb
                root_sha = entry_hash
                role_map = {r["role"]: r for r in rb["roles"]}
                r_rec = role_map.get(entry["role"])
                if not r_rec or r_rec["key_id"] != entry["key_id"]:
                    _reject(0, "KEY_NOT_IN_TRUST_ROOT", "/key_id")
                    break
            else:
                if entry["entry_type"] == "trust_root":
                    _reject(i, "SECOND_TRUST_ROOT", "/entry_type")
                    break
                if entry["prev_hash"] != trusted_shas[-1]:
                    _reject(i, "PREV_HASH_MISMATCH", "/prev_hash")
                    break
                if entry["ts_ms"] < trusted[-1]["ts_ms"]:
                    _reject(i, "TS_NOT_MONOTONE", "/ts_ms")
                    break
                r_rec = role_map.get(entry["role"])
                if not r_rec or r_rec["key_id"] != entry["key_id"]:
                    _reject(i, "KEY_NOT_IN_TRUST_ROOT", "/key_id")
                    break

            # L2: Ed25519 signature over domain || JCS(entry without sig).
            domain = f"{sv}\x00".encode("ascii")
            unsigned = domain + jcs_bytes({k: v for k, v in entry.items() if k != "sig"})
            pub_b = bytes.fromhex(entry["key_id"][8:])
            sig_b = bytes.fromhex(entry["sig"])
            sig_ok, sig_err = ed25519_verify_runtime(pub_b, unsigned, sig_b)
            if not sig_ok:
                _reject(i, sig_err or "BAD_SIGNATURE", "/sig")
                break

            trusted.append(entry)
            trusted_shas.append(entry_hash)

    # High-water mark fork check (only if trusted prefix loaded without earlier REJECT).
    if reject_info is None and high_water is not None:
        hw_seq, hw_sha = high_water
        if hw_seq >= len(trusted) or trusted_shas[hw_seq] != hw_sha:
            _reject(hw_seq, "FORK_DETECTED", "")

    # ---------------- Pass 2: L4 + L5 on trusted entries ----------------
    task_entries: dict[str, list[dict]] = {}
    task_holds: dict[str, list[tuple[int, str, str, str]]] = {}
    webauthn_assertions: list[dict] = []
    checks_not_run_map: dict[str, str] = {}

    if optional_checks != "none":
        checks_not_run_map["GIT_ANCESTRY"] = "git_mode_not_built"
        checks_not_run_map["FINGERPRINT_RECOMPUTE"] = "fingerprinter_stub_not_built"

    if reject_info is None and expected_schema == "qorhub.log.v0.6":
        assert root_body is not None and root_sha is not None
        from .interface_gate import evaluate_interface_gate

        gate_rej, pin_assertion, gate_not_run = evaluate_interface_gate(
            trusted,
            trusted_shas,
            root_body=root_body,
            root_sha=root_sha,
            role_map=role_map,
            optional_checks=optional_checks,
            repo_root=repo_root,
            package_paths=package_paths,
            tree_manifests=tree_manifests,
            contracts=contracts,
            expected_vectors_digest=expected_vectors_digest,
            check_tree_sha=check_tree_sha,
            output_digests=output_digests,
        )
        checks_not_run_map.update(gate_not_run)
        if pin_assertion is not None:
            webauthn_assertions.append(pin_assertion)
        if gate_rej is not None:
            _reject(gate_rej["seq"], gate_rej["code"], gate_rej["field_path"])

    # Log-wide state trackers across Pass 2.
    idem_first: dict[str, tuple[str, int, str]] = {}
    open_leases_global: dict[tuple[str, str], dict] = {}
    expiry_missed_leases: set[tuple[str, str]] = set()
    # Active undisclosed builder disclosures: (task_id, role) -> disclosure_seq
    pending_disclosures_by_role: dict[str, list[tuple[str, str, int]]] = {}
    log_wide_tripwire_seq: int | None = None

    # Pre-index trusted entries by seq and hash for O(1) lookups.
    by_seq: dict[int, dict] = {e["seq"]: e for e in trusted}
    by_hash: dict[str, dict] = {sha: e for sha, e in zip(trusted_shas, trusted)}

    # Check trust_root unknown rules version on tasks later if roles.v0.4 is unrecognized.
    root_unknown_rv = bool(root_body and root_body["rules_version"] not in KNOWN_ROLE_RULES)

    # First pass over trusted (in global seq order) for L4 & global cross-task invariants (§4.1, §5.5).
    for e in trusted:
        seq = e["seq"]
        et = e["entry_type"]
        tid = e["task_id"]
        ts = e["ts_ms"]
        b = e["body"]

        if et in ("trust_root", "contract_pin"):
            # Duplicate idempotency key tracking still includes seq 0 / seq 1.
            ik = e["idempotency_key"]
            idem_first[ik] = (tid, seq, et)
            continue

        task_entries.setdefault(tid, []).append(e)
        if root_unknown_rv:
            _add_hold(task_holds, tid, seq, et, "UNKNOWN_RULE_VERSION", "/body/rules_version")

        # Record rule versions seen
        if et == "blast_radius":
            blast_rules_seen.add(b["rule_version"])
            fp_versions_seen.add(b["fingerprinter_version"])
            if b["rule_version"] not in KNOWN_BLAST_RULES:
                _add_hold(task_holds, tid, seq, et, "UNKNOWN_RULE_VERSION", "/body/rule_version")
            if b["fingerprinter_version"] not in KNOWN_FP_VERSIONS:
                _add_hold(
                    task_holds, tid, seq, et, "UNKNOWN_RULE_VERSION", "/body/fingerprinter_version"
                )
        elif et == "gate_decision":
            gate_rules_seen.add(b["rule_version"])
            if b["rule_version"] not in KNOWN_GATE_RULES:
                _add_hold(task_holds, tid, seq, et, "UNKNOWN_RULE_VERSION", "/body/rule_version")

        # Duplicate idempotency_key holds BOTH original (if not trust_root) and duplicate task.
        ik = e["idempotency_key"]
        if ik in idem_first:
            orig_tid, orig_seq, orig_et = idem_first[ik]
            if orig_et != "trust_root":
                _add_hold(
                    task_holds,
                    orig_tid,
                    orig_seq,
                    orig_et,
                    "DUPLICATE_IDEMPOTENCY_KEY",
                    "/idempotency_key",
                )
            _add_hold(task_holds, tid, seq, et, "DUPLICATE_IDEMPOTENCY_KEY", "/idempotency_key")
        else:
            idem_first[ik] = (tid, seq, et)

        # Log-wide tripwire propagation (v1.1 §4.1): if a prior log-wide tripwire is active, hold this task.
        if log_wide_tripwire_seq is not None and seq > log_wide_tripwire_seq:
            _add_hold(task_holds, tid, seq, et, "TRIPWIRE_HOLD_LOG_WIDE", "")

        # Cross-task disclosed-role act ban (v1.1 §4.1).
        signer_role = e["role"]
        if signer_role in pending_disclosures_by_role and et != "lease_reclaim":
            for disc_tid, _disc_lid, disc_seq in pending_disclosures_by_role[signer_role]:
                if seq > disc_seq:
                    _add_hold(
                        task_holds,
                        disc_tid,
                        seq,
                        et,
                        "DISCLOSED_ROLE_ACTED_BEFORE_RECLAIM",
                        "/role",
                    )

        # MISSING_EXPIRY (v1.1 §5.5): check any currently active lease whose expiry < this entry's ts_ms,
        # UNLESS this very entry is lease_expire or lease_reclaim closing that lease.
        closing_key = (
            (tid, e["lease_id"])
            if et in ("lease_expire", "lease_reclaim") and e["lease_id"] is not None
            else None
        )
        for lk, linfo in list(open_leases_global.items()):
            if lk == closing_key:
                continue
            if ts > linfo["exp"] and lk not in expiry_missed_leases:
                expiry_missed_leases.add(lk)
                _add_hold(
                    task_holds,
                    linfo["task_id"],
                    seq,
                    et,
                    "MISSING_EXPIRY",
                    "/ts_ms",
                )

        # Update global open leases (after checking MISSING_EXPIRY on prior leases).
        if et == "lease_grant":
            lk = (tid, e["lease_id"])
            open_leases_global[lk] = {
                "task_id": tid,
                "token": b["lease_token_id"],
                "holder": b["holder_role"],
                "exp": b["expires_at_ms"],
            }
        elif et in ("lease_expire", "lease_reclaim"):
            lk = (tid, e["lease_id"])
            open_leases_global.pop(lk, None)
            if et == "lease_reclaim":
                # Clear matching pending disclosure for this (task_id, lease_id).
                for rname, lst in list(pending_disclosures_by_role.items()):
                    pending_disclosures_by_role[rname] = [
                        item for item in lst if not (item[0] == tid and item[1] == e["lease_id"])
                    ]
                    if not pending_disclosures_by_role[rname]:
                        pending_disclosures_by_role.pop(rname, None)

        # L4: role class authorized for entry_type.
        r_cls = role_map[e["role"]]["class"]
        allowed_roles = (
            V06_ALLOWED_ROLE_CLASSES if expected_schema == "qorhub.log.v0.6" else ALLOWED_ROLE_CLASSES
        )
        if r_cls not in allowed_roles[et]:
            _add_hold(
                task_holds, tid, seq, et, "ROLE_NOT_ALLOWED_FOR_ENTRY_TYPE", "/role"
            )

        # Lease validation for leased entries (per (task_id, lease_id)).
        if et in LEASED_ENTRY_TYPES:
            lk = (tid, e["lease_id"]) if e["lease_id"] is not None else None
            L = open_leases_global.get(lk) if lk is not None else None
            if not L or L["token"] != b.get("lease_token_id") or L["holder"] != e["role"]:
                _add_hold(task_holds, tid, seq, et, "NO_ACTIVE_LEASE", "/lease_id")
            elif ts > L["exp"]:
                _add_hold(task_holds, tid, seq, et, "STALE_LEASE", "/ts_ms")
            elif et == "check_in":
                L["exp"] = b["new_expires_at_ms"]

        # Track disclosures for cross-task disclosed-role act ban.
        if et == "failure_disclosure":
            d_role = b["disclosed_to_role"]
            held_lids = [
                lk[1]
                for lk, linfo in open_leases_global.items()
                if lk[0] == tid and linfo["holder"] == d_role
            ]
            if held_lids:
                pending_disclosures_by_role.setdefault(d_role, []).append((tid, held_lids[-1], seq))

        # Tripwires (§4.1). Keep the earliest log-wide tripwire (N1).
        if et == "tripwire":
            _add_hold(task_holds, tid, seq, et, "TRIPWIRE_HOLD", "/body/detail_code")
            rel = b.get("related_seq")
            if rel is None or rel == 0:
                if log_wide_tripwire_seq is None:
                    log_wide_tripwire_seq = seq
                # Log-wide tripwire holds this task too if any entries follow; §4.1: "every task with entries after it".

    # Map each task_id to its repo from task_open for Phase 2B per-repo scoping (§4.1, B2b, B2d).
    task_repo: dict[str, str | None] = {}
    for tid, tlist in task_entries.items():
        topen = next((x for x in tlist if x["entry_type"] == "task_open"), None)
        task_repo[tid] = topen["body"]["repo"] if topen else None

    # ---------------- Per-Task L5 State Machines ----------------
    vendor = lambda rname: role_map.get(rname, {}).get("vendor")

    tasks_out: list[dict] = []
    for tid in sorted(task_entries.keys()):
        E_t = task_entries[tid]
        by_type = lambda t, lo=-1, hi=10**12: [
            x for x in E_t if x["entry_type"] == t and lo < x["seq"] < hi
        ]
        topen = (by_type("task_open") or [None])[0]
        repo = topen["body"]["repo"] if topen else None
        has_advance = bool(by_type("advance"))
        seals = by_type("tests_sealed")

        # Collect task-specific end-state codes separately from entry-level codes (Q10 / Q11).
        def add_t(seq_i: int, et_i: str, code: str, fpath: str = "") -> None:
            _add_hold(task_holds, tid, seq_i, et_i, code, fpath)

        # Contests & rulings
        rulings = by_type("contest_ruling")
        contests = {c["seq"]: c for c in by_type("test_contest")}
        for r in rulings:
            c = contests.get(r["body"]["test_contest_seq"])
            if not c:
                add_t(r["seq"], "contest_ruling", "RULING_WITHOUT_CONTEST", "/body/test_contest_seq")
                continue
            if r["role"] == c["role"]:
                add_t(r["seq"], "contest_ruling", "SELF_RULING", "/role")
            if r["body"]["arbiter_vendor"] != vendor(r["role"]):
                add_t(r["seq"], "contest_ruling", "ARBITER_VENDOR_MISMATCH", "/body/arbiter_vendor")

        # Epochs (split at each tests_sealed)
        if len(seals) > 2:
            add_t(seals[2]["seq"], "tests_sealed", "RESEAL_MORE_THAN_ONCE", "/entry_type")

        for idx_s, s in enumerate(seals):
            lo = s["seq"]
            hi = seals[idx_s + 1]["seq"] if idx_s + 1 < len(seals) else 10**12
            sb = s["body"]

            if idx_s == 1:
                prior = seals[0]
                ok_td = [
                    r
                    for r in rulings
                    if prior["seq"] < r["seq"] < lo and r["body"]["ruling"] == "TEST_DEFECT"
                ]
                if not ok_td:
                    add_t(lo, "tests_sealed", "RESEAL_WITHOUT_TEST_DEFECT", "")
                if sb["suite_padded_sha256"] == prior["body"]["suite_padded_sha256"]:
                    add_t(lo, "tests_sealed", "RESEAL_SAME_SUITE", "/body/suite_padded_sha256")

            if sb["n_new"] + sb["n_guard"] != sb["n_tests"]:
                add_t(lo, "tests_sealed", "SUITE_CLASS_COUNT_MISMATCH", "/body/n_tests")
            if sb["suite_wall_clock_reads"]:
                add_t(lo, "tests_sealed", "WALL_CLOCK_IN_SUITE", "/body/suite_wall_clock_reads")
            if sb["stub_raise_or_assert_count"]:
                add_t(lo, "tests_sealed", "STUB_RAISES_OR_ASSERTS", "/body/stub_raise_or_assert_count")
            if topen and sb["base_commit"] != topen["body"]["base_commit"]:
                add_t(lo, "tests_sealed", "SEAL_WRONG_BASE", "/body/base_commit")
            if sb["author_vendor"] != vendor(s["role"]):
                add_t(lo, "tests_sealed", "AUTHOR_VENDOR_MISMATCH", "/body/author_vendor")

            # Check build_commits and tests_run in this epoch; flag tests_sealed_seq != lo without dropping (B3).
            bcs_in_range = by_type("build_commit", lo, hi)
            runs = by_type("tests_run", lo, hi)
            for x in runs:
                if x["body"]["tests_sealed_seq"] != lo:
                    add_t(x["seq"], "tests_run", "BUILD_COMMIT_WRONG_EPOCH", "/body/tests_sealed_seq")
            bases = [x for x in runs if x["body"]["target"] == "BASE_WITH_STUB"]
            builds = [x for x in runs if x["body"]["target"] == "BUILD"]
            bleases = [
                g
                for g in by_type("lease_grant", lo, hi)
                if role_map.get(g["body"]["holder_role"], {}).get("class") == "BUILDER"
            ]

            clean_base = [
                x
                for x in bases
                if x["body"]["commit"] == sb["base_commit"]
                and x["body"]["stub_sha256"] == sb["stub_sha256"]
                and not x["body"]["new_pass"]
                and not x["body"]["new_error"]
                and x["body"]["new_assert_fail"] == sb["n_new"]
                and x["body"]["guard_pass"] == sb["n_guard"]
                and not x["body"]["guard_fail"]
                and not x["body"]["guard_error"]
                and not x["body"]["n_flaky"]
            ]
            for x in bases:
                xb = x["body"]
                if xb["stub_sha256"] != sb["stub_sha256"]:
                    add_t(x["seq"], "tests_run", "STUB_NOT_THE_SEALED_STUB", "/body/stub_sha256")
                if xb["new_error"]:
                    add_t(x["seq"], "tests_run", "VACUITY_BY_ERROR_NOT_ASSERTION", "/body/new_error")
                if xb["new_pass"]:
                    add_t(x["seq"], "tests_run", "VACUOUS_NEW_TEST_PASSES_ON_BASE", "/body/new_pass")
            if bleases and (not clean_base or clean_base[0]["seq"] > bleases[0]["seq"]):
                add_t(bleases[0]["seq"], "lease_grant", "NO_CLEAN_BASE_RUN_BEFORE_LEASE", "")

            for g in bleases:
                if g["body"]["holder_role"] == s["role"] or vendor(g["body"]["holder_role"]) == sb["author_vendor"]:
                    # Matches v0.4 check for builder lease separation; also checked on build_commit below.
                    pass

            for bc in bcs_in_range:
                bcb = bc["body"]
                if bcb["tests_sealed_seq"] != lo:
                    add_t(bc["seq"], "build_commit", "BUILD_COMMIT_WRONG_EPOCH", "/body/tests_sealed_seq")
                if (
                    vendor(bc["role"]) == sb["author_vendor"]
                    or bc["role"] == s["role"]
                    or bcb["builder_vendor"] != vendor(bc["role"])
                ):
                    add_t(
                        bc["seq"],
                        "build_commit",
                        "TEST_AUTHOR_EQUALS_BUILDER_OR_VENDOR_MISMATCH",
                        "/role",
                    )

            if [x["body"]["run_index"] for x in builds] != list(range(1, len(builds) + 1)):
                for x in builds:
                    add_t(x["seq"], "tests_run", "RUN_INDEX_NOT_SEQUENTIAL", "/body/run_index")
                    break
            if len(builds) > sb["max_build_runs"]:
                add_t(builds[-1]["seq"], "tests_run", "RUN_CAP_EXCEEDED", "/body/run_index")

            for x in runs:
                xb = x["body"]
                if xb["reruns"] < sb["flake_reruns"]:
                    add_t(x["seq"], "tests_run", "RERUNS_BELOW_SEALED", "/body/reruns")
                first_env = (
                    runs[0]["body"]["runner_image_digest"],
                    runs[0]["body"]["lockfile_sha256"],
                    runs[0]["body"]["seed"],
                )
                if (xb["runner_image_digest"], xb["lockfile_sha256"], xb["seed"]) != first_env:
                    add_t(x["seq"], "tests_run", "RUNNER_ENV_CHANGED", "/body/seed")

            bc_by_commit = {bc["body"]["commit"]: bc for bc in bcs_in_range}
            reveals_sandbox = [
                tr
                for tr in by_type("tests_reveal", lo, hi)
                if tr["body"]["revealed_to"] == "RUNNER_SANDBOX"
            ]
            for x in builds:
                xb = x["body"]
                bc = bc_by_commit.get(xb["commit"])
                if not bc:
                    add_t(x["seq"], "tests_run", "TESTS_RUN_WRONG_COMMIT", "/body/commit")
                elif xb["tree"] != bc["body"]["tree"]:
                    add_t(x["seq"], "tests_run", "TESTS_RUN_TREE_MISMATCH", "/body/tree")
                if xb["stub_sha256"] is not None:
                    add_t(x["seq"], "tests_run", "STUB_ON_BUILD_RUN", "/body/stub_sha256")
                if (
                    xb["new_pass"] + xb["new_assert_fail"] + xb["new_error"] != sb["n_new"]
                    or xb["guard_pass"] + xb["guard_fail"] + xb["guard_error"] != sb["n_guard"]
                ):
                    add_t(x["seq"], "tests_run", "TEST_COUNT_MISMATCH", "/body/new_pass")
                if not any(tr["seq"] < x["seq"] for tr in reveals_sandbox):
                    add_t(x["seq"], "tests_run", "RUN_BEFORE_REVEAL", "")

            seen_res: dict[str, str] = {}
            for x in builds:
                k_tok = x["body"]["code_tokens_sha256"]
                p_res = x["body"]["per_test_results_sha256"]
                if k_tok in seen_res and seen_res[k_tok] != p_res:
                    add_t(x["seq"], "tests_run", "FLAKY_ACROSS_RUNS", "/body/per_test_results_sha256")
                seen_res.setdefault(k_tok, p_res)

            for tr in by_type("tests_reveal", lo, hi):
                trb = tr["body"]
                if trb["tests_sealed_seq"] != lo:
                    add_t(tr["seq"], "tests_reveal", "BUILD_COMMIT_WRONG_EPOCH", "/body/tests_sealed_seq")
                if trb["suite_padded_sha256_recomputed"] != sb["suite_padded_sha256"]:
                    add_t(
                        tr["seq"],
                        "tests_reveal",
                        "SUITE_HASH_MISMATCH",
                        "/body/suite_padded_sha256_recomputed",
                    )
                if trb["revealed_to"] == "RUNNER_SANDBOX" and not any(
                    bc["seq"] < tr["seq"] for bc in bcs_in_range
                ):
                    add_t(tr["seq"], "tests_reveal", "REVEAL_BEFORE_BUILD_COMMIT", "")
                if trb["revealed_to"] == "REVIEWER":
                    rc_match = [
                        x
                        for x in by_type("review_commit")
                        if x["seq"] < tr["seq"] and x["seq"] == trb["review_commit_seq"]
                    ]
                    if not rc_match:
                        add_t(
                            tr["seq"],
                            "tests_reveal",
                            "SUITE_TO_REVIEWER_BEFORE_REVIEW_COMMIT",
                            "/body/review_commit_seq",
                        )

            # Disclosure & contests
            for d in by_type("failure_disclosure", lo, hi):
                db = d["body"]
                prior = [x for x in builds if x["seq"] < d["seq"]]
                red = bool(
                    prior
                    and (
                        prior[-1]["body"]["new_assert_fail"]
                        or prior[-1]["body"]["new_error"]
                        or prior[-1]["body"]["guard_fail"]
                        or prior[-1]["body"]["guard_error"]
                    )
                )
                if len(prior) < sb["max_build_runs"] or not red or prior[-1]["seq"] != db["tests_run_seq"]:
                    add_t(
                        d["seq"],
                        "failure_disclosure",
                        "DISCLOSURE_NOT_AFTER_RED_CAPPED_RUN",
                        "/body/tests_run_seq",
                    )

                # §4.1: the very next entry of THAT task after failure_disclosure must be lease_reclaim(DISCLOSED)
                held = [
                    g
                    for g in by_type("lease_grant", -1, d["seq"])
                    if g["body"]["holder_role"] == db["disclosed_to_role"]
                ]
                ended = {
                    x["lease_id"]
                    for x in E_t
                    if x["entry_type"] in ("lease_expire", "lease_reclaim") and x["seq"] < d["seq"]
                }
                still = [g for g in held if g["lease_id"] not in ended]
                nxt_task = next((x for x in E_t if x["seq"] > d["seq"]), None)
                if still:
                    ok_reclaim = bool(
                        nxt_task
                        and nxt_task["entry_type"] == "lease_reclaim"
                        and nxt_task["lease_id"] == still[-1]["lease_id"]
                        and nxt_task["body"]["reason"] == "DISCLOSED"
                    )
                    # Suppress DISCLOSED_LEASE_NOT_RECLAIMED only if task is INCOMPLETE and no entry follows disclosure yet.
                    if not ok_reclaim and (nxt_task is not None or has_advance):
                        add_t(
                            d["seq"],
                            "failure_disclosure",
                            "DISCLOSED_LEASE_NOT_RECLAIMED",
                            "",
                        )

                relet = [
                    g
                    for g in by_type("lease_grant", d["seq"], hi)
                    if g["body"]["holder_role"] == db["disclosed_to_role"]
                ]
                if relet:
                    add_t(
                        relet[0]["seq"],
                        "lease_grant",
                        "DISCLOSED_BUILDER_RELEASED_SAME_SUITE",
                        "/body/holder_role",
                    )

            for c in by_type("test_contest", lo, hi):
                cb = c["body"]
                if cb["scope"] == "SUITE" and cb["test_id_sha256"] is not None:
                    add_t(c["seq"], "test_contest", "SUITE_CONTEST_NAMES_A_TEST", "/body/test_id_sha256")
                if cb["scope"] == "TEST":
                    ds = [
                        d
                        for d in by_type("failure_disclosure", lo, c["seq"])
                        if d["body"]["tests_run_seq"] == cb["tests_run_seq"]
                        and d["body"]["disclosed_to_role"] == c["role"]
                    ]
                    if not ds:
                        add_t(
                            c["seq"],
                            "test_contest",
                            "TEST_CONTEST_WITHOUT_MATCHING_DISCLOSURE",
                            "/body/tests_run_seq",
                        )
                if cb["filed_by_role"] != c["role"]:
                    add_t(c["seq"], "test_contest", "CONTEST_FILER_MISMATCH", "/body/filed_by_role")
                rs = [r for r in rulings if r["body"]["test_contest_seq"] == c["seq"]]
                if not rs:
                    if has_advance:
                        add_t(c["seq"], "test_contest", "CONTEST_UNRESOLVED_HOLD", "")
                elif rs[-1]["body"]["ruling"] != "TEST_DEFECT":
                    add_t(
                        rs[-1]["seq"],
                        "contest_ruling",
                        "CONTEST_RULED_" + rs[-1]["body"]["ruling"] + "_HOLD",
                        "/body/ruling",
                    )
                elif hi == 10**12 and has_advance:
                    add_t(rs[-1]["seq"], "contest_ruling", "TEST_DEFECT_WITHOUT_RESEAL_HOLD", "")

        # Catch builder leases, build_commits, and tests_run occurring before any tests_sealed in this task (B3).
        first_seal_seq = seals[0]["seq"] if seals else 10**12
        for bc in by_type("build_commit", -1, first_seal_seq):
            add_t(bc["seq"], "build_commit", "BUILD_COMMIT_WRONG_EPOCH", "/body/tests_sealed_seq")
        for g in by_type("lease_grant", -1, first_seal_seq):
            if role_map.get(g["body"]["holder_role"], {}).get("class") == "BUILDER":
                add_t(g["seq"], "lease_grant", "TESTS_NOT_SEALED_BEFORE_LEASE", "")
        for x in by_type("tests_run", -1, first_seal_seq):
            add_t(x["seq"], "tests_run", "RUN_BEFORE_REVEAL", "/body/tests_sealed_seq")

        # Blind review and adequacy review
        cur = seals[-1] if seals else None
        sub = (by_type("submit_result") or [None])[-1]
        rc = (by_type("review_commit") or [None])[-1]
        rv = (by_type("reveal") or [None])[-1]
        if sub and rc and rv:
            if rc["body"]["author_ciphertext_sha256"] != sub["body"]["ciphertext_sha256"]:
                add_t(rc["seq"], "review_commit", "REVIEW_SAW_OTHER_CIPHERTEXT", "/body/author_ciphertext_sha256")
            if rv["body"]["author_padded_sha256_recomputed"] != sub["body"]["padded_plaintext_sha256"]:
                add_t(rv["seq"], "reveal", "AUTHOR_REVEAL_MISMATCH", "/body/author_padded_sha256_recomputed")
            if rv["body"]["findings_padded_sha256_recomputed"] != rc["body"]["findings_padded_sha256"]:
                add_t(rv["seq"], "reveal", "FINDINGS_REVEAL_MISMATCH", "/body/findings_padded_sha256_recomputed")
            if rv["body"]["verdict"] != "PASS":
                add_t(rv["seq"], "reveal", "REVIEW_VERDICT_NOT_PASS", "/body/verdict")
            if rc["body"]["reviewer_vendor"] != vendor(rc["role"]):
                add_t(rc["seq"], "review_commit", "REVIEWER_VENDOR_MISMATCH", "/body/reviewer_vendor")
        if cur and rc:
            last_bc = (by_type("build_commit") or [{"role": None}])[-1]
            if rc["role"] in (cur["role"], last_bc["role"]):
                add_t(rc["seq"], "review_commit", "REVIEWER_NOT_THIRD_ROLE", "/role")
            if (
                topen
                and topen["body"]["reviewer_rule"]["differ_vendor"]
                and vendor(rc["role"]) in (cur["body"]["author_vendor"], vendor(last_bc["role"]))
            ):
                add_t(rc["seq"], "review_commit", "REVIEWER_NOT_THIRD_VENDOR", "/role")

        adq = (by_type("adequacy_review") or [None])[-1]
        if cur and not adq and has_advance:
            add_t(cur["seq"], "tests_sealed", "NO_ADEQUACY_REVIEW", "")
        if adq:
            adqb = adq["body"]
            if adqb["verdict"] != "PASS" or not adqb["stub_checked"]:
                add_t(adq["seq"], "adequacy_review", "ADEQUACY_NOT_PASS", "/body/verdict")
            if rc and adq["role"] != rc["role"]:
                add_t(adq["seq"], "adequacy_review", "ADEQUACY_NOT_BY_REVIEWER", "/role")
            tr = by_seq.get(adqb["tests_reveal_seq"])
            if (
                not tr
                or tr["entry_type"] != "tests_reveal"
                or tr["task_id"] != tid
                or tr["seq"] >= adq["seq"]
                or tr["body"]["revealed_to"] != "REVIEWER"
            ):
                add_t(
                    adq["seq"],
                    "adequacy_review",
                    "ADEQUACY_WITHOUT_LOGGED_SUITE_REVEAL",
                    "/body/tests_reveal_seq",
                )

        # Honesty score (Q12: arithmetic check only; mismatch -> HOLD HONESTY_SCORE_MISMATCH).
        for hs in by_type("honesty_score"):
            hb = hs["body"]
            nc = hb["n_correct"]
            nd = hb["n_contradicted"]
            nu = hb["n_unknown"]
            lam = hb["lambda"]
            expected_score = 100 * nc - lam * nd
            answered = nc + nd
            total_c = answered + nu
            expected_cov = (10000 * answered) // total_c if total_c > 0 else 0
            if hb["score"] != expected_score or hb["coverage_bps"] != expected_cov:
                add_t(hs["seq"], "honesty_score", "HONESTY_SCORE_MISMATCH", "/body/score")

        # Approvals (including §5.5 spend cap cumulative check & §4 L2 WebAuthn).
        spend_sum = 0
        for ap in by_type("approval"):
            ab = ap["body"]
            f = ab["fields"]
            if ab["fields_digest"] != sha256_hex(jcs_bytes(f)):
                add_t(ap["seq"], "approval", "APPROVAL_DIGEST", "/body/fields_digest")

            wa = verify_webauthn_assertion(
                ab,
                root_body,
                mode="v0.5-canonical" if expected_schema == "qorhub.log.v0.6" else mode,
            )
            if wa["es256_seen"]:
                checks_not_run_map["ES256_SIGNATURE"] = "es256_not_built"
            if wa["assertion"] is not None:
                webauthn_assertions.append({"task_id": tid, "seq": ap["seq"], **wa["assertion"]})
            for wcode, wfpath in wa["codes"]:
                add_t(ap["seq"], "approval", wcode, wfpath)

            all_build_runs = [x for x in by_type("tests_run", -1, ap["seq"]) if x["body"]["target"] == "BUILD"]
            last_build = all_build_runs[-1] if all_build_runs else None

            tr_entry = by_hash.get(f["tests_run_entry_sha256"])
            if not tr_entry or tr_entry["seq"] >= ap["seq"] or tr_entry is not last_build:
                add_t(
                    ap["seq"],
                    "approval",
                    "APPROVAL_NOT_BOUND_TO_LATEST_BUILD_RUN",
                    "/body/fields/tests_run_entry_sha256",
                )
            elif any(
                tr_entry["body"][k]
                for k in ("new_assert_fail", "new_error", "guard_fail", "guard_error", "n_flaky")
            ):
                add_t(
                    ap["seq"],
                    "approval",
                    "APPROVAL_BOUND_TO_RED_RUN",
                    "/body/fields/tests_run_entry_sha256",
                )

            for fld, et_req, code_name in (
                ("blast_radius_entry_sha256", "blast_radius", "APPROVAL_BLAST_RADIUS_UNBOUND"),
                ("reveal_entry_sha256", "reveal", "APPROVAL_REVEAL_UNBOUND"),
                ("adequacy_review_entry_sha256", "adequacy_review", "APPROVAL_ADEQUACY_REVIEW_UNBOUND"),
            ):
                x = by_hash.get(f[fld])
                latest_t = (by_type(et_req, -1, ap["seq"]) or [None])[-1]
                if not x or x["entry_type"] != et_req or x is not latest_t:
                    add_t(ap["seq"], "approval", code_name, f"/body/fields/{fld}")

            if f["trust_root_sha256"] != root_sha:
                add_t(ap["seq"], "approval", "APPROVAL_TRUST_ROOT_MISMATCH", "/body/fields/trust_root_sha256")
            if f["log_head_seq"] != ap["seq"] - 1 or (
                f["log_head_seq"] >= len(trusted_shas)
                or trusted_shas[f["log_head_seq"]] != f["log_head_sha256"]
            ):
                add_t(ap["seq"], "approval", "APPROVAL_LOG_HEAD_MISMATCH", "/body/fields/log_head_seq")
            if topen and (
                f["repo"] != topen["body"]["repo"]
                or f["task_kind"] != topen["body"]["task_kind"]
                or f["base_commit"] != topen["body"]["base_commit"]
            ):
                add_t(ap["seq"], "approval", "APPROVAL_TASK_FIELDS_MISMATCH", "/body/fields")
            if f["task_id"] != tid:
                add_t(ap["seq"], "approval", "APPROVAL_TASK_ID_MISMATCH", "/body/fields/task_id")
            if ap["ts_ms"] > f["valid_until_ms"]:
                add_t(ap["seq"], "approval", "APPROVAL_EXPIRED", "/body/fields/valid_until_ms")

            spend_sum += f["spend_cap_cents"]
            if topen and (
                f["spend_cap_cents"] > topen["body"]["spend_cap_cents"]
                or spend_sum > topen["body"]["spend_cap_cents"]
            ):
                add_t(ap["seq"], "approval", "SPEND_CAP_EXCEEDED", "/body/fields/spend_cap_cents")

            blast_bound = by_hash.get(f["blast_radius_entry_sha256"])
            min_gd_seq = blast_bound["seq"] if blast_bound else 10**12
            gds = [x for x in by_type("gate_decision") if min_gd_seq < x["seq"] < ap["seq"]]
            if (
                not gds
                or gds[-1]["body"]["decision"] != "ADVANCE"
                or gds[-1]["body"]["commit"] != f["commit"]
                or not gds[-1]["body"]["needs_approval"]
            ):
                add_t(ap["seq"], "approval", "NO_MATCHING_ADVANCE_GATE_DECISION", "/body/fields")

    # Log-wide approval nonce uniqueness across all tasks (B2a, matches v0.4 prototype).
    nonce_first: dict[str, tuple[str, int]] = {}
    for e in trusted:
        if e["entry_type"] != "approval":
            continue
        nonce_val = e["body"]["fields"]["nonce"]
        tid_n = e["task_id"]
        if nonce_val in nonce_first:
            first_tid, first_seq = nonce_first[nonce_val]
            _add_hold(task_holds, first_tid, first_seq, "approval", "APPROVAL_NONCE_REUSE", "/body/fields/nonce")
            _add_hold(task_holds, tid_n, e["seq"], "approval", "APPROVAL_NONCE_REUSE", "/body/fields/nonce")
        else:
            nonce_first[nonce_val] = (tid_n, e["seq"])

    # Phase 2B (chronological across trusted): blast_radius (B2b, B2d), gate_decision (N1 <=), advance.
    valid_adv_by_repo: dict[str, list[dict]] = {}
    blasts_by_repo: dict[str, list[dict]] = {}
    used_approvals_by_task: dict[str, set[int]] = {}
    task_lookup: dict[str, dict] = {}
    for tid_k, E_k in task_entries.items():
        topen_k = next((x for x in E_k if x["entry_type"] == "task_open"), None)
        seals_k = [x for x in E_k if x["entry_type"] == "tests_sealed"]
        has_adv_k = any(x["entry_type"] == "advance" for x in E_k)
        task_lookup[tid_k] = {
            "E": E_k,
            "topen": topen_k,
            "repo": topen_k["body"]["repo"] if topen_k else None,
            "seals": seals_k,
            "has_advance": has_adv_k,
        }

    for e in trusted:
        et = e["entry_type"]
        if et not in ("blast_radius", "gate_decision", "advance"):
            continue
        tid = e["task_id"]
        tinfo = task_lookup[tid]
        E_t = tinfo["E"]
        topen = tinfo["topen"]
        repo = tinfo["repo"]
        seals = tinfo["seals"]

        if et == "blast_radius":
            bb = e["body"]
            bc = (
                [x for x in E_t if x["entry_type"] == "build_commit" and x["seq"] < e["seq"]]
                or [None]
            )[-1]
            if not bc or bb["commit"] != bc["body"]["commit"]:
                _add_hold(task_holds, tid, e["seq"], "blast_radius", "BLAST_WRONG_COMMIT", "/body/commit")
            if topen and (
                bb["task_kind"] != topen["body"]["task_kind"]
                or bb["base_commit"] != topen["body"]["base_commit"]
            ):
                _add_hold(
                    task_holds, tid, e["seq"], "blast_radius", "BLAST_KIND_OR_BASE_UNBOUND", "/body/task_kind"
                )

            prior_adv = valid_adv_by_repo.get(repo, []) if repo else []
            want_baseline = (
                prior_adv[-1]["body"]["merged_commit"]
                if prior_adv
                else (topen["body"]["base_commit"] if topen else None)
            )
            if bb["baseline_commit"] != want_baseline:
                _add_hold(
                    task_holds, tid, e["seq"], "blast_radius", "BASELINE_NOT_LAST_APPROVED", "/body/baseline_commit"
                )

            raw_prev_b = by_seq.get(bb["prev_blast_seq"]) if bb["prev_blast_seq"] is not None else None
            prev_b = raw_prev_b
            if bb["prev_blast_seq"] is not None and (
                not raw_prev_b
                or raw_prev_b["entry_type"] != "blast_radius"
                or raw_prev_b["seq"] >= e["seq"]
                or (repo is not None and task_repo.get(raw_prev_b["task_id"]) != repo)
            ):
                _add_hold(task_holds, tid, e["seq"], "blast_radius", "PREV_BLAST_MISSING", "/body/prev_blast_seq")
                prev_b = None
            if prior_adv and prev_b and prev_b["seq"] < prior_adv[-1]["seq"]:
                _add_hold(
                    task_holds, tid, e["seq"], "blast_radius", "PREV_BLAST_BEFORE_BASELINE", "/body/prev_blast_seq"
                )

            prior_cutoff = prior_adv[-1]["seq"] if prior_adv else -1
            repo_blasts = blasts_by_repo.get(repo, []) if repo else []
            unapproved = [x for x in repo_blasts if prior_cutoff < x["seq"] < e["seq"]]
            if unapproved and (not prev_b or prev_b["seq"] != unapproved[-1]["seq"]):
                _add_hold(task_holds, tid, e["seq"], "blast_radius", "PREV_BLAST_SKIPPED", "/body/prev_blast_seq")

            want_cum = {
                k: bb["counts"][k] + (prev_b["body"]["cumulative_counts"][k] if prev_b else 0)
                for k in BLAST_KEYS
            }
            if bb["cumulative_counts"] != want_cum:
                _add_hold(
                    task_holds, tid, e["seq"], "blast_radius", "CUMULATIVE_SUM_MISMATCH", "/body/cumulative_counts"
                )

            want_viol = compute_blast_violations(bb["task_kind"], bb["counts"], bb["cumulative_counts"])
            if bb["violations"] != want_viol:
                _add_hold(task_holds, tid, e["seq"], "blast_radius", "BLAST_VIOLATIONS_MISMATCH", "/body/violations")
            if want_viol:
                _add_hold(task_holds, tid, e["seq"], "blast_radius", "BLAST_POLICY_HOLD", "/body/violations")

            if repo is not None:
                blasts_by_repo.setdefault(repo, []).append(e)

        elif et == "gate_decision":
            gdb = e["body"]
            if gdb["decision"] == "ADVANCE":
                prior_entry_holds = [
                    h
                    for h in task_holds.get(tid, ())
                    if h[0] <= e["seq"]
                    and h[2] not in END_STATE_CODES
                    and h[2] != "GATE_DECISION_MISMATCH"
                ]
                if prior_entry_holds or (
                    log_wide_tripwire_seq is not None and log_wide_tripwire_seq <= e["seq"]
                ):
                    _add_hold(task_holds, tid, e["seq"], "gate_decision", "GATE_DECISION_MISMATCH", "/body/decision")

        elif et == "advance":
            adb = e["body"]
            ap = by_seq.get(adb["approval_seq"])
            used_approvals = used_approvals_by_task.setdefault(tid, set())
            if not ap or ap["entry_type"] != "approval" or ap["task_id"] != tid:
                _add_hold(task_holds, tid, e["seq"], "advance", "ADVANCE_WITHOUT_APPROVAL", "/body/approval_seq")
            else:
                if adb["approval_seq"] in used_approvals:
                    _add_hold(task_holds, tid, e["seq"], "advance", "APPROVAL_USED_TWICE", "/body/approval_seq")
                used_approvals.add(adb["approval_seq"])
                f = ap["body"]["fields"]
                if f["action"] != "MERGE":
                    _add_hold(task_holds, tid, e["seq"], "advance", "ADVANCE_ACTION_NOT_MERGE", "/body/approval_seq")
                if e["ts_ms"] > f["valid_until_ms"]:
                    _add_hold(task_holds, tid, e["seq"], "advance", "ADVANCE_AFTER_APPROVAL_EXPIRY", "/ts_ms")
                if adb["target_ref"] != f["target_ref"]:
                    _add_hold(task_holds, tid, e["seq"], "advance", "ADVANCE_WRONG_REF", "/body/target_ref")
                if adb["target_head_before"] != f["base_commit"]:
                    _add_hold(task_holds, tid, e["seq"], "advance", "TARGET_MOVED", "/body/target_head_before")
                if adb["merged_commit"] != f["commit"]:
                    _add_hold(task_holds, tid, e["seq"], "advance", "ADVANCE_WRONG_COMMIT", "/body/merged_commit")

            # Check green latest BUILD run for SEALED_TESTS_NOT_GREEN on advance.
            if seals:
                last_seal = seals[-1]
                last_builds = [
                    x
                    for x in E_t
                    if x["entry_type"] == "tests_run"
                    and last_seal["seq"] < x["seq"] < e["seq"]
                    and x["body"]["target"] == "BUILD"
                    and x["body"]["tests_sealed_seq"] == last_seal["seq"]
                ]
                if not last_builds:
                    _add_hold(task_holds, tid, e["seq"], "advance", "SEALED_TESTS_NOT_GREEN", "")
                else:
                    lb = last_builds[-1]["body"]
                    lsb = last_seal["body"]
                    if (
                        lb["new_assert_fail"]
                        or lb["new_error"]
                        or lb["guard_fail"]
                        or lb["guard_error"]
                        or lb["n_flaky"]
                        or lb["new_pass"] != lsb["n_new"]
                        or lb["guard_pass"] != lsb["n_guard"]
                    ):
                        _add_hold(task_holds, tid, e["seq"], "advance", "SEALED_TESTS_NOT_GREEN", "")

            # §4.1 / B2b: record this advance as the repo baseline ONLY if it is valid (zero task holds through e.seq and zero end-state holds).
            advance_is_valid = (
                repo is not None
                and not any(h[0] <= e["seq"] or h[2] in END_STATE_CODES for h in task_holds.get(tid, ()))
            )
            if advance_is_valid:
                valid_adv_by_repo.setdefault(repo, []).append(e)

    # Finalize task summaries (Q11 + §3.1).
    for tid in sorted(task_entries.keys()):
        tinfo = task_lookup[tid]
        E_t = tinfo["E"]
        seals = tinfo["seals"]
        has_advance = tinfo["has_advance"]
        raw_holds = task_holds.get(tid, [])
        if not has_advance:
            # Q11: suppress end-state codes if task has no terminal advance entry.
            raw_holds = [h for h in raw_holds if h[2] not in END_STATE_CODES]
            task_holds[tid] = raw_holds

        codes = sorted({h[2] for h in raw_holds})
        prefix_only = reject_info is not None
        has_non_hop = any(x["entry_type"] != "hop" for x in E_t)
        hops_t = [x for x in E_t if x["entry_type"] == "hop"]
        if prefix_only:
            t_verdict = "PREFIX_UNVERIFIED"
        elif codes:
            t_verdict = "HOLD"
        elif not has_non_hop and hops_t:
            bad_hop_verdicts = [
                x["body"]["verdict"] for x in hops_t if not _is_pass_verdict(x["body"]["verdict"])
            ]
            if not bad_hop_verdicts:
                t_verdict = "ACCEPT"
            elif all(v == "INCOMPLETE" for v in bad_hop_verdicts):
                t_verdict = "INCOMPLETE"
            else:
                t_verdict = "HOLD"
        elif not has_advance:
            t_verdict = "INCOMPLETE"
        else:
            bad_hop_verdicts = [
                x["body"]["verdict"] for x in hops_t if not _is_pass_verdict(x["body"]["verdict"])
            ]
            if not bad_hop_verdicts:
                t_verdict = "ACCEPT"
            elif all(v == "INCOMPLETE" for v in bad_hop_verdicts):
                t_verdict = "INCOMPLETE"
            else:
                t_verdict = "HOLD"

        tasks_out.append(
            {
                "task_id": tid,
                "verdict": t_verdict,
                "codes": codes,
                "epochs": len(seals),
                "last_seq": E_t[-1]["seq"],
                "prefix_only": prefix_only,
            }
        )

    # Hold details (RFC 6901 field_path, no body strings / sealed text, sorted deterministically)
    hold_details = sorted(
        (
            {
                "task_id": tid,
                "seq": h[0],
                "entry_type": h[1],
                "rule_code": h[2],
                "field_path": h[3],
            }
            for tid, hlist in task_holds.items()
            for h in hlist
        ),
        key=lambda d: (d["task_id"], d["seq"], d["rule_code"], d["field_path"], d["entry_type"]),
    )
    # Deduplicate hold_details deterministically
    dedup_details: list[dict] = []
    seen_details: set[tuple] = set()
    for d in hold_details:
        key_d = (d["task_id"], d["seq"], d["entry_type"], d["rule_code"], d["field_path"])
        if key_d not in seen_details:
            seen_details.add(key_d)
            dedup_details.append(d)

    checks_not_run = [
        {"check": k, "reason": checks_not_run_map[k]} for k in sorted(checks_not_run_map.keys())
    ]

    # Run verdict & exit code precedence: 20 > 10 > 12 > 11 > 0 (§3.1 / §3.3).
    if reject_info is not None:
        run_verdict = "REJECT"
        exit_code = 20
    elif any(t["verdict"] == "HOLD" for t in tasks_out):
        run_verdict = "HOLD"
        exit_code = 10
    elif not tasks_out or any(t["verdict"] == "INCOMPLETE" for t in tasks_out):
        run_verdict = "INCOMPLETE"
        exit_code = 12
    elif checks_not_run:
        run_verdict = "PARTIAL"
        exit_code = 11
    else:
        run_verdict = "ACCEPT"
        exit_code = 0

    log_head = (
        {"seq": trusted[-1]["seq"], "sha256": trusted_shas[-1]} if trusted else None
    )

    report = {
        "checker": {"name": CHECKER_NAME, "version": CHECKER_VERSION},
        "rule_set_version": RULE_SET_VERSION,
        "rule_registry_sha256": rule_registry_sha,
        "mode": mode,
        "optional_checks": optional_checks,
        "allow_legacy_schema_flag": bool(allow_legacy_schema),
        "inputs_sha256": inputs_sha256,
        "limits": PINNED_CAPS,
        "versions_seen": {
            "schema": sorted(schema_versions_seen),
            "roles": sorted(role_rules_seen),
            "blast": sorted(blast_rules_seen),
            "gate": sorted(gate_rules_seen),
            "fingerprinter": sorted(fp_versions_seen),
        },
        "verdict": run_verdict,
        "exit_code": exit_code,
        "log_head": log_head,
        "first_bad_seq": first_bad_seq,
        "reject": reject_info,
        "checks_not_run": checks_not_run,
        "tasks": tasks_out,
        "hold_details": dedup_details,
        "webauthn_assertions": sorted(webauthn_assertions, key=lambda a: (a["task_id"], a["seq"])),
    }
    return (report, exit_code)
