"""Offline v0.6 INTERFACE gate and NIT-1 role-class resolution."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from .crypto import verify_webauthn_assertion
from .strict_json import sha256_hex


def _ensure_contract_pkg() -> None:
    """Import sibling qorhub_contract when PYTHONPATH omits ideas/agent-hub-contract."""
    try:
        import qorhub_contract  # noqa: F401
        return
    except ModuleNotFoundError:
        pass
    candidate = Path(__file__).resolve().parents[2] / "agent-hub-contract"
    if candidate.is_dir() and str(candidate) not in sys.path:
        sys.path.append(str(candidate))


_ensure_contract_pkg()

from qorhub_contract.constants import (  # noqa: E402
    BYTE_RULE_ID,
    CONTRACT_PIN_ALLOWED_ROLE_CLASSES,
    HOP_ALLOWED_ROLE_CLASSES,
    INTERFACE_CONTRACT_PIN_BAD_SIG,
    INTERFACE_CONTRACT_PIN_INVALID,
    INTERFACE_CONTRACT_PIN_MISSING,
    INTERFACE_CONTRACT_PIN_NOT_SEQ_1,
    INTERFACE_CONTRACT_STALE_TREE_SHA,
    INTERFACE_HOP_BYTE_RULE_MISMATCH,
    INTERFACE_HOP_COMMIT_HEAD_MISMATCH,
    INTERFACE_HOP_CONTRACT_MISMATCH,
    INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE,
    INTERFACE_HOP_KEY_ID_FORMAT_MISMATCH,
    INTERFACE_HOP_SCHEMA_UNEMITTED,
    INTERFACE_HOP_UNKNOWN_PACKAGE,
    INTERFACE_HOP_VERDICT_MISMATCH,
    INTERFACE_ROLE_KEY_MISMATCH,
    INTERFACE_SECOND_CONTRACT_PIN,
    INTERFACE_VECTORS_DIGEST_MISMATCH,
    KEY_ID_FORMAT,
    SHA256_RE,
    VERDICT_SET,
    ContractError,
)
from qorhub_contract.schema import (  # noqa: E402
    check_pin_not_expired,
    is_pass_verdict,
    map_exit_code,
    validate_contract,
    validate_contract_bytes,
    validate_contract_pin_entry,
    validate_hop_entry,
)
from qorhub_contract.tree import compute_git_tree_sha, compute_tree_sha  # noqa: E402
from qorhub_contract.vectors import load_pin_digest  # noqa: E402


def resolve_role_class(role_name: object, key_id: object, trust_root_body: dict) -> str:
    """Resolve an envelope role name to its registered class in trust_root.roles[].

    Settles NIT-1: v0.4 fixture role names (e.g. BUILDER-B, REVIEWER-A, SPEC-A)
    are mapped through trust_root.roles[] before U0's class-name check; unmapped
    role names and mismatched keys fail closed with INTERFACE_ROLE_KEY_MISMATCH.
    """
    if not isinstance(role_name, str):
        raise ContractError(
            INTERFACE_ROLE_KEY_MISMATCH,
            "/role",
            "envelope role must be a string",
        )
    roles = trust_root_body.get("roles", [])
    rec = next((r for r in roles if r.get("role") == role_name), None)
    if rec is None:
        raise ContractError(
            INTERFACE_ROLE_KEY_MISMATCH,
            "/role",
            f"unmapped role {role_name!r} is absent from trust_root.roles[]",
        )
    if rec.get("key_id") != key_id:
        raise ContractError(
            INTERFACE_ROLE_KEY_MISMATCH,
            "/key_id",
            f"key_id for role {role_name!r} does not match trust_root.roles[]",
        )
    role_class = rec.get("class")
    if not isinstance(role_class, str):
        raise ContractError(
            INTERFACE_ROLE_KEY_MISMATCH,
            "/role",
            f"role {role_name!r} has invalid registered class",
        )
    return role_class


def validate_v06_entry_syntax(
    entry: dict,
    trust_root_body: dict,
    *,
    seen_contract_pin: bool,
) -> tuple[str, str] | None:
    """Validate a v0.6 contract_pin or hop entry, settling NIT-1 before U0 checks.

    Returns ``None`` on success, or ``(rule_code, field_path)`` on rejection.
    """
    et = entry.get("entry_type")
    if et == "contract_pin":
        if seen_contract_pin:
            return (INTERFACE_SECOND_CONTRACT_PIN, "/entry_type")
        try:
            resolved_class = resolve_role_class(entry.get("role"), entry.get("key_id"), trust_root_body)
            if resolved_class not in CONTRACT_PIN_ALLOWED_ROLE_CLASSES:
                return (INTERFACE_ROLE_KEY_MISMATCH, "/role")
            resolved_entry = dict(entry)
            resolved_entry["role"] = resolved_class
            validate_contract_pin_entry(resolved_entry, now_ms=entry.get("ts_ms"))
        except ContractError as exc:
            return (exc.code, exc.field_path)
        return None

    if et == "hop":
        try:
            resolved_class = resolve_role_class(entry.get("role"), entry.get("key_id"), trust_root_body)
            if resolved_class not in HOP_ALLOWED_ROLE_CLASSES:
                return (INTERFACE_ROLE_KEY_MISMATCH, "/role")
        except ContractError as exc:
            return (exc.code, exc.field_path)

        body = entry.get("body")
        if isinstance(body, dict):
            if "byte_rule" in body and body["byte_rule"] != BYTE_RULE_ID:
                return (INTERFACE_HOP_BYTE_RULE_MISMATCH, "/body/byte_rule")
            if "key_id_format" in body and body["key_id_format"] != KEY_ID_FORMAT:
                return (INTERFACE_HOP_KEY_ID_FORMAT_MISMATCH, "/body/key_id_format")
            if "verdict" in body and isinstance(body["verdict"], str) and body["verdict"] not in VERDICT_SET:
                return (INTERFACE_HOP_VERDICT_MISMATCH, "/body/verdict")

        try:
            resolved_entry = dict(entry)
            resolved_entry["role"] = resolved_class
            validate_hop_entry(resolved_entry)
        except ContractError as exc:
            return (exc.code, exc.field_path)
        return None

    return None


def _discover_repo_package_paths(repo_root: Path) -> dict[str, str]:
    """Discover package_id -> relative path under repo_root/ideas/*/contract.json."""
    discovered: dict[str, str] = {}
    ideas_dir = repo_root / "ideas"
    if not ideas_dir.is_dir():
        return discovered
    for cpath in sorted(ideas_dir.glob("*/contract.json")):
        try:
            contract = validate_contract_bytes(cpath.read_bytes(), canonical_only=True)
        except ContractError:
            continue
        rel = cpath.parent.relative_to(repo_root).as_posix()
        discovered[contract["package"]] = rel
    return discovered


def _discover_repo_package_paths_git(repo_root: Path, commit_head: str) -> dict[str, str]:
    """Discover package_id -> relative path at commit_head:ideas/*/contract.json with zero writes."""
    discovered: dict[str, str] = {}
    try:
        proc = subprocess.run(
            ["git", "ls-tree", "-z", "--name-only", f"{commit_head}:ideas"],
            cwd=repo_root,
            capture_output=True,
            check=False,
        )
    except OSError:
        return discovered
    if proc.returncode != 0:
        return discovered
    for raw_name in sorted(proc.stdout.split(b"\x00")):
        if not raw_name:
            continue
        dirname = raw_name.decode("utf-8", errors="replace")
        rel = f"ideas/{dirname}"
        try:
            loaded = _load_contract_from_git(repo_root, commit_head, rel)
        except ContractError:
            continue
        if loaded is not None:
            discovered[loaded[0]["package"]] = rel
    return discovered


def _load_contract_from_git(repo_root: Path, commit_head: str, rel_path: str) -> tuple[dict, str] | None:
    """Read and validate contract.json at commit_head:rel_path without mutating git."""
    norm_rel = rel_path.replace("\\", "/").strip("/")
    spec = f"{commit_head}:{norm_rel}/contract.json" if norm_rel else f"{commit_head}:contract.json"
    try:
        proc = subprocess.run(
            ["git", "show", spec],
            cwd=repo_root,
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    raw = proc.stdout
    obj = validate_contract_bytes(raw, canonical_only=True)
    return obj, sha256_hex(raw)


def _normalize_contracts(
    contracts: dict[str, dict | str | Path] | None,
) -> dict[str, tuple[dict, str | None]]:
    out: dict[str, tuple[dict, str | None]] = {}
    if not contracts:
        return out
    for pkg, val in contracts.items():
        if isinstance(val, (str, Path)):
            raw = Path(val).read_bytes()
            obj = validate_contract_bytes(raw, canonical_only=True)
            out[pkg] = (obj, sha256_hex(raw))
        elif isinstance(val, dict):
            obj = validate_contract(val)
            out[pkg] = (obj, None)
        else:
            raise ContractError(
                INTERFACE_HOP_CONTRACT_MISMATCH,
                "/contracts",
                f"invalid contract entry type for {pkg!r}",
            )
    return out


def _effective_contract_sha256(contract_obj: dict, raw_sha256: str | None) -> str:
    if raw_sha256 is not None:
        return raw_sha256
    from qorhub_contract.strict_jcs import jcs_bytes

    return sha256_hex(jcs_bytes(contract_obj))


def evaluate_interface_gate(
    trusted: list[dict],
    trusted_shas: list[str],
    *,
    root_body: dict,
    root_sha: str,
    role_map: dict[str, dict],
    optional_checks: str = "default",
    repo_root: str | Path | None = None,
    package_paths: dict[str, str | Path] | None = None,
    tree_manifests: dict[str, str] | None = None,
    contracts: dict[str, dict | str | Path] | None = None,
    expected_vectors_digest: str | None = None,
    check_tree_sha: bool | None = None,
    output_digests: dict[int | str, str | bytes] | None = None,
) -> tuple[dict | None, dict | None, dict[str, str]]:
    """Run all SPEC-v0.6 §4 INTERFACE gate checks on a Pass-1-verified v0.6 log.

    Returns ``(reject_info_or_none, pin_webauthn_assertion_or_none, extra_checks_not_run)``.
    """
    if len(trusted) <= 1:
        # Seq 0 trust_root only (used during log init / prefix validation); INCOMPLETE rather than REJECT.
        return None, None, {}

    pin_entries = [e for e in trusted if e["entry_type"] == "contract_pin"]
    if not pin_entries:
        return (
            {"seq": 1, "code": INTERFACE_CONTRACT_PIN_MISSING, "field_path": "/entry_type"},
            None,
            {},
        )
    if len(pin_entries) > 1:
        return (
            {
                "seq": pin_entries[1]["seq"],
                "code": INTERFACE_SECOND_CONTRACT_PIN,
                "field_path": "/entry_type",
            },
            None,
            {},
        )

    pin_entry = pin_entries[0]
    pin_seq = pin_entry["seq"]
    if pin_seq != 1:
        return (
            {
                "seq": pin_seq,
                "code": INTERFACE_CONTRACT_PIN_NOT_SEQ_1,
                "field_path": "/seq",
            },
            None,
            {},
        )

    pin_body = pin_entry["body"]
    pin_fields = pin_body["fields"]
    if pin_fields["trust_root_sha256"] != root_sha:
        return (
            {
                "seq": pin_seq,
                "code": INTERFACE_CONTRACT_PIN_INVALID,
                "field_path": "/body/fields/trust_root_sha256",
            },
            None,
            {},
        )

    # Verify owner WebAuthn assertion on contract_pin over fields_digest.
    wa = verify_webauthn_assertion(pin_body, root_body, mode="v0.5-canonical")
    if wa["codes"]:
        return (
            {
                "seq": pin_seq,
                "code": INTERFACE_CONTRACT_PIN_BAD_SIG,
                "field_path": wa["codes"][0][1],
            },
            None,
            {},
        )
    pin_assertion = (
        {"task_id": pin_entry["task_id"], "seq": pin_seq, **wa["assertion"]}
        if wa["assertion"] is not None
        else None
    )

    pinned_vd = expected_vectors_digest if expected_vectors_digest is not None else load_pin_digest()
    repo_root_path = Path(repo_root) if repo_root is not None else None
    repo_is_git = bool(repo_root_path is not None and (repo_root_path / ".git").exists())
    pin_commit_head = pin_fields["commit_head"]
    pkg_paths_str: dict[str, str | Path] = dict(package_paths) if package_paths else {}
    if repo_root_path is not None and not pkg_paths_str:
        pkg_paths_str = (
            _discover_repo_package_paths_git(repo_root_path, pin_commit_head)
            if repo_is_git
            else _discover_repo_package_paths(repo_root_path)
        )

    try:
        loaded_contracts = _normalize_contracts(contracts)
    except (ContractError, OSError):
        return (
            {
                "seq": pin_seq,
                "code": INTERFACE_HOP_CONTRACT_MISMATCH,
                "field_path": "/body/fields/contracts",
            },
            pin_assertion,
            {},
        )
    manifests = dict(tree_manifests) if tree_manifests is not None else {}

    tree_check_enabled = (
        bool(check_tree_sha)
        or repo_root_path is not None
        or tree_manifests is not None
        or package_paths is not None
    )
    extra_not_run: dict[str, str] = {}
    if not tree_check_enabled and optional_checks != "none":
        extra_not_run["INTERFACE_TREE_SHA"] = "no_repo_or_tree_manifest_supplied"

    pinned_by_pkg: dict[str, dict] = {}

    for idx_c, pinned in enumerate(pin_fields["contracts"]):
        pkg = pinned["package"]
        pinned_by_pkg[pkg] = pinned

        if pinned["vectors_digest"] != pinned_vd:
            return (
                {
                    "seq": pin_seq,
                    "code": INTERFACE_VECTORS_DIGEST_MISMATCH,
                    "field_path": f"/body/fields/contracts/{idx_c}/vectors_digest",
                },
                pin_assertion,
                extra_not_run,
            )

        # Load contract.json from pinned git tree (preferred when repo_root is git) or package folder.
        pkg_p = pkg_paths_str.get(pkg)
        if repo_root_path is not None and pkg_p is not None:
            rel_p = Path(pkg_p)
            rel_str = rel_p.as_posix() if not rel_p.is_absolute() else rel_p.relative_to(repo_root_path).as_posix()
            try:
                from_git = _load_contract_from_git(repo_root_path, pin_commit_head, rel_str)
            except ContractError:
                return (
                    {
                        "seq": pin_seq,
                        "code": INTERFACE_HOP_CONTRACT_MISMATCH,
                        "field_path": f"/body/fields/contracts/{idx_c}/contract_sha256",
                    },
                    pin_assertion,
                    extra_not_run,
                )
            if from_git is not None:
                loaded_contracts[pkg] = from_git
            elif not repo_is_git:
                cfile = repo_root_path / rel_str / "contract.json"
                if cfile.is_file():
                    try:
                        raw_c = cfile.read_bytes()
                        loaded_contracts[pkg] = (
                            validate_contract_bytes(raw_c, canonical_only=True),
                            sha256_hex(raw_c),
                        )
                    except (ContractError, OSError):
                        return (
                            {
                                "seq": pin_seq,
                                "code": INTERFACE_HOP_CONTRACT_MISMATCH,
                                "field_path": f"/body/fields/contracts/{idx_c}/contract_sha256",
                            },
                            pin_assertion,
                            extra_not_run,
                        )
        elif pkg not in loaded_contracts and pkg_p is not None:
            cfile = Path(pkg_p) / "contract.json"
            if cfile.is_file():
                try:
                    raw_c = cfile.read_bytes()
                    loaded_contracts[pkg] = (
                        validate_contract_bytes(raw_c, canonical_only=True),
                        sha256_hex(raw_c),
                    )
                except (ContractError, OSError):
                    return (
                        {
                            "seq": pin_seq,
                            "code": INTERFACE_HOP_CONTRACT_MISMATCH,
                            "field_path": f"/body/fields/contracts/{idx_c}/contract_sha256",
                        },
                        pin_assertion,
                        extra_not_run,
                    )

        if pkg not in loaded_contracts:
            extra_not_run["INTERFACE_CONTRACT_NOT_LOADED"] = "contract_not_loaded_for_pinned_package"

        if pkg in loaded_contracts:
            c_obj, c_raw_sha = loaded_contracts[pkg]
            if c_obj.get("package") != pkg:
                return (
                    {
                        "seq": pin_seq,
                        "code": INTERFACE_CONTRACT_PIN_INVALID,
                        "field_path": f"/body/fields/contracts/{idx_c}/package",
                    },
                    pin_assertion,
                    extra_not_run,
                )
            if _effective_contract_sha256(c_obj, c_raw_sha) != pinned["contract_sha256"]:
                return (
                    {
                        "seq": pin_seq,
                        "code": INTERFACE_HOP_CONTRACT_MISMATCH,
                        "field_path": f"/body/fields/contracts/{idx_c}/contract_sha256",
                    },
                    pin_assertion,
                    extra_not_run,
                )
            if c_obj.get("tree_sha") != pinned["tree_sha"]:
                return (
                    {
                        "seq": pin_seq,
                        "code": INTERFACE_CONTRACT_STALE_TREE_SHA,
                        "field_path": f"/body/fields/contracts/{idx_c}/tree_sha",
                    },
                    pin_assertion,
                    extra_not_run,
                )
            if c_obj.get("vectors_digest") != pinned_vd:
                return (
                    {
                        "seq": pin_seq,
                        "code": INTERFACE_VECTORS_DIGEST_MISMATCH,
                        "field_path": f"/body/fields/contracts/{idx_c}/vectors_digest",
                    },
                    pin_assertion,
                    extra_not_run,
                )

        if tree_check_enabled:
            actual_tree: str | None = None
            if pkg in manifests:
                actual_tree = manifests[pkg]
            elif repo_root_path is not None and pkg in pkg_paths_str:
                rel_p = Path(pkg_paths_str[pkg])
                rel_str = (
                    rel_p.relative_to(repo_root_path).as_posix()
                    if rel_p.is_absolute()
                    else rel_p.as_posix()
                )
                try:
                    actual_tree = compute_git_tree_sha(repo_root_path, pin_commit_head, rel_str)
                except ContractError:
                    actual_tree = None
            elif pkg in pkg_paths_str:
                try:
                    actual_tree = compute_tree_sha(pkg_paths_str[pkg])
                except ContractError:
                    actual_tree = None

            if actual_tree is None or actual_tree != pinned["tree_sha"]:
                return (
                    {
                        "seq": pin_seq,
                        "code": INTERFACE_CONTRACT_STALE_TREE_SHA,
                        "field_path": f"/body/fields/contracts/{idx_c}/tree_sha",
                    },
                    pin_assertion,
                    extra_not_run,
                )

    # Index approved commits by task_id if any approval/advance exists in the log.
    approved_commits_by_task: dict[str, set[str]] = {}
    for e in trusted:
        if e["entry_type"] == "approval":
            c_sha = e["body"]["fields"].get("commit")
            if isinstance(c_sha, str):
                approved_commits_by_task.setdefault(e["task_id"], set()).add(c_sha)
        elif e["entry_type"] == "advance":
            m_sha = e["body"].get("merged_commit")
            if isinstance(m_sha, str):
                approved_commits_by_task.setdefault(e["task_id"], set()).add(m_sha)

    prior_hop_output_digests: set[str] = set()
    emitted_schemas_so_far: set[str] = set()

    for e in trusted:
        if e["entry_type"] != "hop":
            continue
        seq = e["seq"]
        hb = e["body"]
        pkg = hb["package"]

        # 1. Expiration check against hop.ts_ms (SPEC-v0.6 §3.1).
        try:
            check_pin_not_expired(pin_fields["valid_until_ms"], e["ts_ms"])
        except ContractError as exc:
            return (
                {"seq": seq, "code": exc.code, "field_path": exc.field_path},
                pin_assertion,
                extra_not_run,
            )

        # 2. Pinned package membership.
        pinned = pinned_by_pkg.get(pkg)
        if pinned is None:
            return (
                {"seq": seq, "code": INTERFACE_HOP_UNKNOWN_PACKAGE, "field_path": "/body/package"},
                pin_assertion,
                extra_not_run,
            )

        # 3. Contract SHA-256 binding.
        if hb["contract_sha256"] != pinned["contract_sha256"]:
            return (
                {
                    "seq": seq,
                    "code": INTERFACE_HOP_CONTRACT_MISMATCH,
                    "field_path": "/body/contract_sha256",
                },
                pin_assertion,
                extra_not_run,
            )

        # 4. (role, class, key_id) binding against both trust_root.roles[] and contract_pin.roles[].
        r_rec = role_map.get(e["role"])
        if not r_rec or r_rec["key_id"] != e["key_id"]:
            return (
                {"seq": seq, "code": INTERFACE_ROLE_KEY_MISMATCH, "field_path": "/role"},
                pin_assertion,
                extra_not_run,
            )
        r_class = r_rec["class"]
        if not any(
            rb["role"] == e["role"] and rb["class"] == r_class and rb["key_id"] == e["key_id"]
            for rb in pinned["roles"]
        ):
            return (
                {"seq": seq, "code": INTERFACE_ROLE_KEY_MISMATCH, "field_path": "/role"},
                pin_assertion,
                extra_not_run,
            )

        # 5. input_head on spine (<seq>:<64-hex> earlier entry or <64-hex> earlier hop output_digest).
        input_head = hb["input_head"]
        if ":" in input_head:
            ref_seq_s, ref_sha = input_head.split(":", 1)
            ref_seq = int(ref_seq_s)
            if not (0 <= ref_seq < seq and ref_seq < len(trusted_shas) and trusted_shas[ref_seq] == ref_sha):
                return (
                    {
                        "seq": seq,
                        "code": INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE,
                        "field_path": "/body/input_head",
                    },
                    pin_assertion,
                    extra_not_run,
                )
        elif input_head not in prior_hop_output_digests:
            return (
                {
                    "seq": seq,
                    "code": INTERFACE_HOP_INPUT_HEAD_NOT_ON_SPINE,
                    "field_path": "/body/input_head",
                },
                pin_assertion,
                extra_not_run,
            )

        # 6. commit_head matches contract_pin.commit_head (and any approved task commit).
        if hb["commit_head"] != pin_commit_head:
            return (
                {
                    "seq": seq,
                    "code": INTERFACE_HOP_COMMIT_HEAD_MISMATCH,
                    "field_path": "/body/commit_head",
                },
                pin_assertion,
                extra_not_run,
            )
        task_approved = approved_commits_by_task.get(e["task_id"])
        if task_approved and hb["commit_head"] not in task_approved:
            return (
                {
                    "seq": seq,
                    "code": INTERFACE_HOP_COMMIT_HEAD_MISMATCH,
                    "field_path": "/body/commit_head",
                },
                pin_assertion,
                extra_not_run,
            )

        c_entry = loaded_contracts.get(pkg)
        contract_obj = c_entry[0] if c_entry is not None else None
        if contract_obj is None:
            extra_not_run["INTERFACE_CONTRACT_NOT_LOADED"] = "contract_not_loaded_for_pinned_package"
        elif hb["contract_sha256"] != _effective_contract_sha256(contract_obj, c_entry[1]):
            return (
                {
                    "seq": seq,
                    "code": INTERFACE_HOP_CONTRACT_MISMATCH,
                    "field_path": "/body/contract_sha256",
                },
                pin_assertion,
                extra_not_run,
            )

        # Validate output_digest format and optional expected output_digests mapping.
        out_dig = hb.get("output_digest")
        if not isinstance(out_dig, str) or not SHA256_RE.fullmatch(out_dig):
            return (
                {
                    "seq": seq,
                    "code": INTERFACE_HOP_CONTRACT_MISMATCH,
                    "field_path": "/body/output_digest",
                },
                pin_assertion,
                extra_not_run,
            )
        if output_digests is not None:
            exp_key = (
                seq
                if seq in output_digests
                else (str(seq) if str(seq) in output_digests else (pkg if pkg in output_digests else None))
            )
            if exp_key is not None:
                exp_val = output_digests[exp_key]
                if isinstance(exp_val, bytes):
                    exp_hex = sha256_hex(exp_val)
                elif isinstance(exp_val, str) and SHA256_RE.fullmatch(exp_val):
                    exp_hex = exp_val
                else:
                    exp_hex = ""
                if out_dig != exp_hex:
                    return (
                        {
                            "seq": seq,
                            "code": INTERFACE_HOP_CONTRACT_MISMATCH,
                            "field_path": "/body/output_digest",
                        },
                        pin_assertion,
                        extra_not_run,
                    )

        # 7. consumed_schema emitted upstream and declared in contract.consumes (when contract loaded).
        consumed = hb["consumed_schema"]
        if consumed is not None:
            if consumed not in emitted_schemas_so_far:
                return (
                    {
                        "seq": seq,
                        "code": INTERFACE_HOP_SCHEMA_UNEMITTED,
                        "field_path": "/body/consumed_schema",
                    },
                    pin_assertion,
                    extra_not_run,
                )
            if contract_obj is not None and consumed not in contract_obj.get("consumes", ()):
                return (
                    {
                        "seq": seq,
                        "code": INTERFACE_HOP_SCHEMA_UNEMITTED,
                        "field_path": "/body/consumed_schema",
                    },
                    pin_assertion,
                    extra_not_run,
                )
        emitted = hb["emitted_schema"]
        if emitted is not None and contract_obj is not None and emitted not in contract_obj.get("emits", ()):
            return (
                {
                    "seq": seq,
                    "code": INTERFACE_HOP_SCHEMA_UNEMITTED,
                    "field_path": "/body/emitted_schema",
                },
                pin_assertion,
                extra_not_run,
            )

        # 8. byte_rule and key_id_format match spec and contract.json.
        if hb["byte_rule"] != BYTE_RULE_ID or (
            contract_obj is not None and hb["byte_rule"] != contract_obj.get("byte_rule")
        ):
            return (
                {
                    "seq": seq,
                    "code": INTERFACE_HOP_BYTE_RULE_MISMATCH,
                    "field_path": "/body/byte_rule",
                },
                pin_assertion,
                extra_not_run,
            )
        if hb["key_id_format"] != KEY_ID_FORMAT or (
            contract_obj is not None and hb["key_id_format"] != contract_obj.get("key_id_format")
        ):
            return (
                {
                    "seq": seq,
                    "code": INTERFACE_HOP_KEY_ID_FORMAT_MISMATCH,
                    "field_path": "/body/key_id_format",
                },
                pin_assertion,
                extra_not_run,
            )

        # 9. verdict matches contract.verdict_map[exit_code].
        if contract_obj is not None:
            try:
                expected_verdict = map_exit_code(contract_obj, hb["exit_code"])
            except ContractError:
                return (
                    {
                        "seq": seq,
                        "code": INTERFACE_HOP_VERDICT_MISMATCH,
                        "field_path": "/body/exit_code",
                    },
                    pin_assertion,
                    extra_not_run,
                )
            if hb["verdict"] != expected_verdict:
                return (
                    {
                        "seq": seq,
                        "code": INTERFACE_HOP_VERDICT_MISMATCH,
                        "field_path": "/body/verdict",
                    },
                    pin_assertion,
                    extra_not_run,
                )

        # 10. vectors_digest matches pinned conformance vector digest.
        if hb["vectors_digest"] != pinned_vd or hb["vectors_digest"] != pinned["vectors_digest"]:
            return (
                {
                    "seq": seq,
                    "code": INTERFACE_VECTORS_DIGEST_MISMATCH,
                    "field_path": "/body/vectors_digest",
                },
                pin_assertion,
                extra_not_run,
            )

        prior_hop_output_digests.add(hb["output_digest"])
        if emitted is not None:
            emitted_schemas_so_far.add(emitted)

    return None, pin_assertion, extra_not_run
