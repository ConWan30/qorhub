"""Reference checker for QorHub v0.7 algorithm-tagged key ids, sig sets, policy, and readiness."""

from __future__ import annotations

from .constants import (
    ALG_POLICY_SCHEMA,
    BAD_KEY_ID,
    COMPONENT_RAW_PUB_BYTES,
    COMPONENT_RAW_SIG_BYTES,
    KEYID_DOMAIN,
    LOG_SIGN_DOMAIN,
    LOWER_HEX_RE,
    OWNER_CLASSES,
    PASS_VERDICT,
    PQ_ALG_NOT_ALLOWED,
    PQ_COMPONENT_ALGS,
    PQ_DOWNGRADE,
    PQ_KEY_FINGERPRINT_MISMATCH,
    PQ_OWNER_CLASS_BELOW_POLICY,
    PQ_PHASES,
    PQ_POLICY_INVALID,
    PQ_POLICY_LOOSENED,
    PQ_POLICY_MISMATCH,
    PQ_SEAL_MISSING,
    PQ_SIG_INVALID,
    PQ_SIG_SET_MISMATCH,
    PQ_SIG_STRIPPED,
    PQ_SUITES,
    PQ_VERIFIER_UNAVAILABLE,
    SAFE_INT_MAX,
    SHA256_RE,
    PQError,
    SuiteSpec,
    is_pass_verdict,
    verdict_for_code,
)
from .crypto_backend import verify_component_batch
from .strict_jcs import jcs_bytes, sha256_hex

_PHASE_KEYS = frozenset(
    {"phase", "effective_seq", "allowed_suites", "require_seal", "min_owner_class"}
)
_POLICY_KEYS = frozenset({"schema", "phases"})


def _is_nonneg_safe_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= SAFE_INT_MAX


def parse_key_id(key_id: object, *, field_path: str = "/key_id") -> tuple[SuiteSpec, str]:
    """Parse '<suite>:<64-hex>' against the closed suite registry."""
    if not isinstance(key_id, str) or ":" not in key_id:
        raise PQError(BAD_KEY_ID, field_path, "key_id must have '<suite>:<64-hex>' format")
    suite_name, hex_part = key_id.split(":", 1)
    suite = PQ_SUITES.get(suite_name)
    if suite is None:
        raise PQError(BAD_KEY_ID, field_path, f"unknown suite {suite_name!r}")
    if not SHA256_RE.fullmatch(hex_part):
        raise PQError(BAD_KEY_ID, field_path, "key_id hex suffix must be 64 lowercase hex chars")
    return suite, hex_part


def _validate_pubkeys_map(
    suite: SuiteSpec, pubkeys: object, *, field_path: str = "/pubkeys"
) -> dict[str, bytes]:
    if not isinstance(pubkeys, dict):
        raise PQError(PQ_KEY_FINGERPRINT_MISMATCH, field_path, "pubkeys must be an object")
    expected_algs = set(suite.components)
    if set(pubkeys.keys()) != expected_algs:
        raise PQError(
            PQ_KEY_FINGERPRINT_MISMATCH,
            field_path,
            f"pubkeys keys {sorted(pubkeys.keys())} do not match suite {suite.name!r}",
        )
    out: dict[str, bytes] = {}
    for alg in suite.components:
        val = pubkeys[alg]
        exp_bytes = COMPONENT_RAW_PUB_BYTES[alg]
        if (
            not isinstance(val, str)
            or len(val) != exp_bytes * 2
            or not LOWER_HEX_RE.fullmatch(val)
        ):
            raise PQError(
                PQ_KEY_FINGERPRINT_MISMATCH,
                f"{field_path}/{alg}",
                f"pubkey for {alg} must be {exp_bytes * 2} lowercase hex chars",
            )
        out[alg] = bytes.fromhex(val)
    return out


def compute_key_fingerprint(suite_name: str, pubkeys: dict[str, str]) -> str:
    """Compute SHA-256 of canonical qorhub.keyid.v1 fingerprint payload."""
    suite = PQ_SUITES.get(suite_name)
    if suite is None:
        raise PQError(BAD_KEY_ID, "/suite", f"unknown suite {suite_name!r}")
    _validate_pubkeys_map(suite, pubkeys)
    payload = {
        "domain": KEYID_DOMAIN,
        "pubkeys": {alg: pubkeys[alg] for alg in suite.components},
        "suite": suite.name,
    }
    return sha256_hex(jcs_bytes(payload))


def validate_key_binding(
    key_id: object, pubkeys: object, *, field_path: str = "/key_id"
) -> tuple[SuiteSpec, dict[str, bytes]]:
    """Validate key_id against pubkeys (raw key for ed25519; qorhub.keyid.v1 fingerprint for PQ/hybrid)."""
    suite, hex_part = parse_key_id(key_id, field_path=field_path)
    decoded = _validate_pubkeys_map(suite, pubkeys)
    if not suite.fingerprint_based:
        # Plain ed25519 key_id carries the raw 32-byte public key in its 64-hex suffix
        if hex_part != decoded["ed25519"].hex():
            raise PQError(
                PQ_KEY_FINGERPRINT_MISMATCH,
                field_path,
                "ed25519 key_id hex does not match pubkeys.ed25519",
            )
    else:
        expected_fp = compute_key_fingerprint(suite.name, pubkeys)  # type: ignore[arg-type]
        if hex_part != expected_fp:
            raise PQError(
                PQ_KEY_FINGERPRINT_MISMATCH,
                field_path,
                f"key_id fingerprint {hex_part} != computed {expected_fp}",
            )
    return suite, decoded


def entry_signing_bytes(entry: dict) -> bytes:
    """Return domain-separated v0.7 signing input bytes for an entry."""
    if not isinstance(entry, dict):
        raise PQError(PQ_SIG_INVALID, "/", "entry must be a JSON object")
    without_sigs = {k: v for k, v in entry.items() if k != "sigs"}
    return LOG_SIGN_DOMAIN + jcs_bytes(without_sigs)


def check_sigs_set(
    suite: SuiteSpec, sigs: object, *, field_path: str = "/sigs"
) -> dict[str, bytes]:
    """Validate sigs object keys match suite components and decode signature hex bytes."""
    if not isinstance(sigs, dict):
        raise PQError(PQ_SIG_SET_MISMATCH, field_path, "sigs must be an object")
    expected = set(suite.components)
    actual = set(sigs.keys())
    if actual != expected:
        missing = expected - actual
        extra = actual - expected
        if not extra and (missing & PQ_COMPONENT_ALGS):
            raise PQError(
                PQ_SIG_STRIPPED,
                field_path,
                f"missing required PQ signature component(s): {sorted(missing)}",
            )
        raise PQError(
            PQ_SIG_SET_MISMATCH,
            field_path,
            f"sigs keys {sorted(actual)} do not match suite components {sorted(expected)}",
        )

    decoded: dict[str, bytes] = {}
    for alg in suite.components:
        hex_sig = sigs[alg]
        exp_bytes = COMPONENT_RAW_SIG_BYTES[alg]
        if (
            not isinstance(hex_sig, str)
            or len(hex_sig) != exp_bytes * 2
            or not LOWER_HEX_RE.fullmatch(hex_sig)
        ):
            raise PQError(
                PQ_SIG_INVALID,
                f"{field_path}/{alg}",
                f"signature for {alg} must be {exp_bytes * 2} lowercase hex chars",
            )
        decoded[alg] = bytes.fromhex(hex_sig)
    return decoded


def verify_entry_signatures(
    entry: dict,
    pubkeys: dict[str, str],
    *,
    backend: str = "auto",
) -> SuiteSpec:
    """Verify key_id, fingerprint, exact sigs set, and every component signature."""
    if not isinstance(entry, dict):
        raise PQError(PQ_SIG_INVALID, "/", "entry must be an object")
    suite, pub_bytes = validate_key_binding(entry.get("key_id"), pubkeys)
    sig_bytes = check_sigs_set(suite, entry.get("sigs"))
    msg = entry_signing_bytes(entry)

    items = [
        (alg, pub_bytes[alg], msg, sig_bytes[alg])
        for alg in suite.components
    ]
    verdicts = verify_component_batch(items, backend=backend)
    for alg, ok in zip(suite.components, verdicts):
        if not ok:
            raise PQError(
                PQ_SIG_INVALID,
                f"/sigs/{alg}",
                f"{alg} signature verification failed",
            )
    return suite


def validate_alg_policy(policy: object, *, field_path: str = "/alg_policy") -> dict:
    """Validate a qorhub.alg_policy.v0 document."""
    if not isinstance(policy, dict) or set(policy.keys()) != _POLICY_KEYS:
        raise PQError(
            PQ_POLICY_INVALID,
            field_path,
            "alg_policy must have exact keys {'schema', 'phases'}",
        )
    if policy["schema"] != ALG_POLICY_SCHEMA:
        raise PQError(
            PQ_POLICY_INVALID,
            f"{field_path}/schema",
            f"alg_policy schema must equal {ALG_POLICY_SCHEMA!r}",
        )
    phases = policy["phases"]
    if not isinstance(phases, list) or not phases:
        raise PQError(
            PQ_POLICY_INVALID,
            f"{field_path}/phases",
            "phases must be a non-empty list",
        )

    prev_seq = -1
    prev_rank = -1
    for i, ph in enumerate(phases):
        ppath = f"{field_path}/phases/{i}"
        if not isinstance(ph, dict) or set(ph.keys()) != _PHASE_KEYS:
            raise PQError(PQ_POLICY_INVALID, ppath, "phase entry has invalid keys")
        phase_name = ph["phase"]
        if not isinstance(phase_name, str) or phase_name not in PQ_PHASES:
            raise PQError(PQ_POLICY_INVALID, f"{ppath}/phase", f"unknown phase {phase_name!r}")
        phase_rank = PQ_PHASES[phase_name]
        if phase_rank < prev_rank:
            raise PQError(
                PQ_POLICY_INVALID,
                f"{ppath}/phase",
                "phase rank must be non-decreasing across phases",
            )
        prev_rank = phase_rank

        eff_seq = ph["effective_seq"]
        if not _is_nonneg_safe_int(eff_seq):
            raise PQError(
                PQ_POLICY_INVALID,
                f"{ppath}/effective_seq",
                "effective_seq must be a non-negative safe integer",
            )
        if eff_seq <= prev_seq:
            raise PQError(
                PQ_POLICY_INVALID,
                f"{ppath}/effective_seq",
                "effective_seq must be strictly increasing across phases",
            )
        prev_seq = eff_seq

        allowed = ph["allowed_suites"]
        if not isinstance(allowed, list) or not allowed:
            raise PQError(
                PQ_POLICY_INVALID,
                f"{ppath}/allowed_suites",
                "allowed_suites must be a non-empty list",
            )
        seen: set[str] = set()
        for j, sname in enumerate(allowed):
            if not isinstance(sname, str) or sname not in PQ_SUITES:
                raise PQError(
                    PQ_POLICY_INVALID,
                    f"{ppath}/allowed_suites/{j}",
                    f"unknown suite {sname!r}",
                )
            if sname in seen:
                raise PQError(
                    PQ_POLICY_INVALID,
                    f"{ppath}/allowed_suites/{j}",
                    f"duplicate suite {sname!r}",
                )
            if PQ_SUITES[sname].rank < phase_rank:
                raise PQError(
                    PQ_POLICY_INVALID,
                    f"{ppath}/allowed_suites/{j}",
                    f"suite {sname!r} is weaker than phase {phase_name!r}",
                )
            seen.add(sname)

        if not isinstance(ph["require_seal"], bool):
            raise PQError(
                PQ_POLICY_INVALID,
                f"{ppath}/require_seal",
                "require_seal must be a boolean",
            )
        min_owner = ph["min_owner_class"]
        if not isinstance(min_owner, str) or min_owner not in OWNER_CLASSES:
            raise PQError(
                PQ_POLICY_INVALID,
                f"{ppath}/min_owner_class",
                f"unknown owner class {min_owner!r}",
            )

    return policy


def alg_policy_sha256(policy: dict) -> str:
    """Validate and return the canonical JCS SHA-256 of an alg_policy document."""
    validate_alg_policy(policy)
    return sha256_hex(jcs_bytes(policy))


def check_contract_pin_policy(contract_pin: dict, alg_policy: dict) -> str:
    """Verify contract_pin.alg_policy_sha256 matches sha256(jcs_bytes(alg_policy))."""
    computed = alg_policy_sha256(alg_policy)
    if not isinstance(contract_pin, dict):
        raise PQError(PQ_POLICY_MISMATCH, "/contract_pin", "contract_pin must be an object")
    fields = contract_pin.get("fields", contract_pin)
    pinned = fields.get("alg_policy_sha256") if isinstance(fields, dict) else None
    if not isinstance(pinned, str) or not SHA256_RE.fullmatch(pinned):
        raise PQError(
            PQ_POLICY_MISMATCH,
            "/contract_pin/alg_policy_sha256",
            "missing or invalid alg_policy_sha256",
        )
    if pinned != computed:
        raise PQError(
            PQ_POLICY_MISMATCH,
            "/contract_pin/alg_policy_sha256",
            f"pinned alg_policy_sha256 {pinned} != computed {computed}",
        )
    return computed


def active_phase_for_seq(policy: dict, seq: int) -> dict:
    """Return the active policy phase for a non-negative integer seq."""
    validate_alg_policy(policy)
    if not _is_nonneg_safe_int(seq):
        raise PQError(PQ_POLICY_INVALID, "/seq", "seq must be a non-negative safe integer")
    active: dict | None = None
    for ph in policy["phases"]:
        if ph["effective_seq"] <= seq:
            active = ph
        else:
            break
    if active is None:
        raise PQError(
            PQ_POLICY_INVALID,
            "/seq",
            f"no alg_policy phase covers seq {seq}",
        )
    return active


def check_alg_policy_floor(policy: dict, verifier_floor: dict) -> None:
    """Ensure policy is at least as strict as verifier_floor at every seq."""
    validate_alg_policy(policy, field_path="/alg_policy")
    validate_alg_policy(verifier_floor, field_path="/verifier_floor")

    floor_start = verifier_floor["phases"][0]["effective_seq"]
    policy_start = policy["phases"][0]["effective_seq"]
    if policy_start > floor_start:
        raise PQError(
            PQ_POLICY_LOOSENED,
            "/alg_policy/phases/0/effective_seq",
            f"policy starts at seq {policy_start} after floor start {floor_start}",
        )

    critical_seqs = sorted(
        {ph["effective_seq"] for ph in policy["phases"]}
        | {ph["effective_seq"] for ph in verifier_floor["phases"]}
    )
    for s in critical_seqs:
        if s < floor_start:
            continue
        p_phase = active_phase_for_seq(policy, s)
        f_phase = active_phase_for_seq(verifier_floor, s)
        if PQ_PHASES[p_phase["phase"]] < PQ_PHASES[f_phase["phase"]]:
            raise PQError(
                PQ_POLICY_LOOSENED,
                f"/alg_policy/seq/{s}",
                f"phase {p_phase['phase']!r} is weaker than floor {f_phase['phase']!r} at seq {s}",
            )
        if OWNER_CLASSES[p_phase["min_owner_class"]] < OWNER_CLASSES[f_phase["min_owner_class"]]:
            raise PQError(
                PQ_POLICY_LOOSENED,
                f"/alg_policy/seq/{s}",
                f"min_owner_class {p_phase['min_owner_class']!r} is below floor {f_phase['min_owner_class']!r}",
            )
        if f_phase["require_seal"] and not p_phase["require_seal"]:
            raise PQError(
                PQ_POLICY_LOOSENED,
                f"/alg_policy/seq/{s}",
                f"policy drops require_seal at seq {s}",
            )
        extra_suites = set(p_phase["allowed_suites"]) - set(f_phase["allowed_suites"])
        if extra_suites:
            raise PQError(
                PQ_POLICY_LOOSENED,
                f"/alg_policy/seq/{s}",
                f"policy allows suites outside verifier floor at seq {s}: {sorted(extra_suites)}",
            )


def check_entry_against_policy(policy: dict, seq: int, suite_name: str) -> dict:
    """Validate an entry suite at seq against active alg_policy phase."""
    suite = PQ_SUITES.get(suite_name)
    if suite is None:
        raise PQError(BAD_KEY_ID, "/suite", f"unknown suite {suite_name!r}")
    phase = active_phase_for_seq(policy, seq)
    required_rank = PQ_PHASES[phase["phase"]]
    if suite.rank < required_rank:
        raise PQError(
            PQ_DOWNGRADE,
            "/suite",
            f"suite {suite_name!r} (class {suite.suite_class}) downgraded below phase {phase['phase']!r} at seq {seq}",
        )
    if suite.name not in phase["allowed_suites"]:
        raise PQError(
            PQ_ALG_NOT_ALLOWED,
            "/suite",
            f"suite {suite_name!r} is not in allowed_suites for phase {phase['phase']!r} at seq {seq}",
        )
    return phase


def evaluate_readiness(
    *,
    policy: dict,
    seq: int,
    suite_name: str,
    owner_class: str,
    has_valid_seal: bool,
    verifier_available: bool = True,
) -> dict:
    """Evaluate PQ readiness and return a dict using only the U0 7-value verdict enum."""
    suite = PQ_SUITES.get(suite_name)
    suite_class = suite.suite_class if suite is not None else None

    if not verifier_available:
        return {
            "verdict": verdict_for_code(PQ_VERIFIER_UNAVAILABLE),
            "code": PQ_VERIFIER_UNAVAILABLE,
            "pass": False,
            "suite_class": suite_class,
            "owner_class": owner_class,
            "phase": None,
            "seal_required": None,
            "has_valid_seal": bool(has_valid_seal),
            "verifier_available": False,
        }

    try:
        phase = check_entry_against_policy(policy, seq, suite_name)
    except PQError as exc:
        return {
            "verdict": exc.verdict,
            "code": exc.code,
            "pass": False,
            "suite_class": suite_class,
            "owner_class": owner_class,
            "phase": None,
            "seal_required": None,
            "has_valid_seal": bool(has_valid_seal),
            "verifier_available": True,
        }

    if owner_class not in OWNER_CLASSES or OWNER_CLASSES[owner_class] < OWNER_CLASSES[phase["min_owner_class"]]:
        return {
            "verdict": verdict_for_code(PQ_OWNER_CLASS_BELOW_POLICY),
            "code": PQ_OWNER_CLASS_BELOW_POLICY,
            "pass": False,
            "suite_class": suite_class,
            "owner_class": owner_class,
            "phase": phase["phase"],
            "seal_required": phase["require_seal"],
            "has_valid_seal": bool(has_valid_seal),
            "verifier_available": True,
        }

    if phase["require_seal"] and not has_valid_seal:
        return {
            "verdict": verdict_for_code(PQ_SEAL_MISSING),
            "code": PQ_SEAL_MISSING,
            "pass": False,
            "suite_class": suite_class,
            "owner_class": owner_class,
            "phase": phase["phase"],
            "seal_required": True,
            "has_valid_seal": False,
            "verifier_available": True,
        }

    return {
        "verdict": PASS_VERDICT,
        "code": "OK",
        "pass": is_pass_verdict(PASS_VERDICT),
        "suite_class": suite_class,
        "owner_class": owner_class,
        "phase": phase["phase"],
        "seal_required": phase["require_seal"],
        "has_valid_seal": bool(has_valid_seal),
        "verifier_available": True,
    }


def check_entry(
    *,
    entry: dict,
    key_roster: dict[str, dict[str, str]],
    alg_policy: dict,
    contract_pin: dict,
    owner_class: str,
    has_valid_seal: bool,
    verifier_floor: dict | None = None,
    backend: str = "auto",
) -> dict:
    """Verify a whole entry end-to-end: pin, floor, key_roster lookup, sigs, policy, owner class, seal."""
    suite_class: str | None = None
    try:
        check_contract_pin_policy(contract_pin, alg_policy)
        if verifier_floor is not None:
            check_alg_policy_floor(alg_policy, verifier_floor)

        if not isinstance(entry, dict) or not _is_nonneg_safe_int(entry.get("seq")):
            raise PQError(
                PQ_POLICY_INVALID,
                "/seq",
                "entry must be an object with a non-negative safe integer seq",
            )

        key_id = entry.get("key_id")
        parsed_suite, _ = parse_key_id(key_id)
        suite_class = parsed_suite.suite_class

        if not isinstance(key_roster, dict) or key_id not in key_roster:
            raise PQError(
                PQ_KEY_FINGERPRINT_MISMATCH,
                "/key_id",
                f"key_id {key_id!r} not found in key_roster",
            )

        verified_suite = verify_entry_signatures(entry, key_roster[key_id], backend=backend)
        suite_class = verified_suite.suite_class
        return evaluate_readiness(
            policy=alg_policy,
            seq=entry["seq"],
            suite_name=verified_suite.name,
            owner_class=owner_class,
            has_valid_seal=has_valid_seal,
            verifier_available=True,
        )
    except PQError as exc:
        return {
            "verdict": exc.verdict,
            "code": exc.code,
            "pass": False,
            "suite_class": suite_class,
            "owner_class": owner_class,
            "phase": None,
            "seal_required": None,
            "has_valid_seal": bool(has_valid_seal),
            "verifier_available": exc.code != PQ_VERIFIER_UNAVAILABLE,
        }
