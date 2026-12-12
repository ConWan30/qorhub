"""Standalone QorHub v0.5/v0.6 log writer. No qor-loop operational wiring."""
from __future__ import annotations

import copy
import hashlib
import importlib
import os
import re
from pathlib import Path

try:
    import qorhub_replay
    from qorhub_replay.checker import check_log_bytes, parse_high_water, parse_trust_root_pin
    from qorhub_replay.crypto import ed25519_precheck_pub, ed25519_precheck_sig
    from qorhub_replay.registry import (
        ALLOWED_ROLE_CLASSES,
        PINNED_CAPS,
        RULE_REGISTRY,
        RULE_SET_VERSION,
        V06_ALLOWED_ROLE_CLASSES,
    )
    from qorhub_replay.schema import V04_SCHEMA, validate_schema
    from qorhub_replay.strict_json import StrictJsonError, jcs_bytes, parse_strict_json_bytes
except Exception as exc:  # startup failure is fail-closed
    raise RuntimeError("pinned checker import failed") from exc

SCHEMA_VERSION = "qorhub.log.v0.5"
SCHEMA_VERSION_V06 = "qorhub.log.v0.6"
SUPPORTED_SCHEMA_VERSIONS = frozenset({SCHEMA_VERSION, SCHEMA_VERSION_V06})
ZERO_HASH = "0" * 64
EXPECTED_CHECKER_TREE_SHA256 = "2fe514052b94a30e0f41e160790efe69c2cb71c191de60cbf3b0127bc0fb790b"
EXPECTED_SCHEMA_SHA256 = "c68ad8c7be0d47c7ccfd2b2bb7318f88c23c1e737d0b7855a9c71a39a295575b"
EXPECTED_RULE_REGISTRY_SHA256 = "2dff1cf7817bdbfb3469d967b84a18bf4bd348dac843cb3b84165710ef4fdda2"
EXPECTED_RULE_SET_VERSION = "qorhub.rules.v1.2"

# Public test-vector keys only. Runtime never stores or derives the corresponding seeds.
EXAMPLE_ONLY_KEY_IDS = frozenset({
    "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
    "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
    "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
    "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
    "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
    "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
    "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
    "ed25519:23d715e8f6261abc85cd9112556486464d171e82838289b5283569071b4cca82",
    "ed25519:1be81418f00c3f4d9a16bfcc79f98dc8ab46bcc2c26b774de929e274dd488c02",
    "ed25519:9b3a9b3b011ba3507900cc6667793242dd73233a3ab0336cda72fbb64f41f2e6",
})

EXAMPLE_ONLY_OWNER_PUBLIC_KEYS = frozenset({
    "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc",
})


class WriterError(Exception):
    def __init__(self, message: str, exit_code: int = 2):
        super().__init__(message)
        self.exit_code = exit_code


class UsageError(WriterError):
    pass


class LockError(WriterError):
    def __init__(self, message="lock not acquired"):
        super().__init__(message, 4)


class TornTailError(WriterError):
    def __init__(self, message="torn or empty log tail"):
        super().__init__(message, 20)


class AppendIOError(WriterError):
    """An OS error after the append started. Exit 3, as before; only the message changes."""

    def __init__(self, message):
        super().__init__(message, 3)


def _append_io_message(step: str, exc: OSError) -> str:
    errno_text = exc.errno if getattr(exc, "errno", None) is not None else "UNKNOWN"
    return (
        f"{step} failed after the append started ({type(exc).__name__}, errno {errno_text}); "
        "the line may already be on disk, in part or in full, and the log may now hold a partial "
        "or full extra line; check the log before any retry"
    )


class SelfCheckError(WriterError):
    def __init__(self, message, exit_code=20):
        super().__init__(message, exit_code)


class ConfirmPinError(SelfCheckError):
    def __init__(self, pin: str, head: str, missing: bool):
        super().__init__("confirm-pin is required" if missing else "confirm-pin mismatch", 20)
        self.candidate_pin = pin
        self.candidate_head = head


def newline_stable_bytes(data: bytes) -> bytes:
    return data.replace(bytes([13, 10]), bytes([10])).replace(bytes([13]), bytes([10]))


def checker_tree_digest(root: Path | None = None) -> str:
    if root is None:
        root = Path(qorhub_replay.__file__).resolve().parent
    h = hashlib.sha256()
    files = sorted(
        [p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts],
        key=lambda p: str(p.relative_to(root)).replace(os.sep, "/"),
    )
    for p in files:
        rel = str(p.relative_to(root)).replace(os.sep, "/")
        h.update(rel.encode())
        h.update(b"\0")
        h.update(hashlib.sha256(newline_stable_bytes(p.read_bytes())).hexdigest().encode())
        h.update(b"\n")
    return h.hexdigest()


def verify_checker_pin() -> None:
    if checker_tree_digest() != EXPECTED_CHECKER_TREE_SHA256:
        raise UsageError("checker tree digest mismatch", 2)
    schema_path = Path(qorhub_replay.__file__).resolve().parent / "schemas" / "v0.4.json"
    if hashlib.sha256(newline_stable_bytes(schema_path.read_bytes())).hexdigest() != EXPECTED_SCHEMA_SHA256:
        raise UsageError("checker schema digest mismatch", 2)
    if hashlib.sha256(jcs_bytes(RULE_REGISTRY)).hexdigest() != EXPECTED_RULE_REGISTRY_SHA256:
        raise UsageError("checker rule registry digest mismatch", 2)
    if RULE_SET_VERSION != EXPECTED_RULE_SET_VERSION:
        raise UsageError("checker rule-set version mismatch", 2)


def _parse_log_bytes(raw: bytes) -> tuple[bytes, list[bytes], list[dict]]:
    if not raw:
        return raw, [], []
    if not raw.endswith(b"\n") or b"\r" in raw:
        raise TornTailError()
    lines = raw[:-1].split(b"\n")
    entries = []
    for line in lines:
        try:
            entry = parse_strict_json_bytes(line)
        except Exception as exc:
            raise TornTailError("complete log does not parse") from exc
        if line != jcs_bytes(entry):
            raise TornTailError("log line is not canonical")
        entries.append(entry)
    return raw, lines, entries


def _read_log(path: Path) -> tuple[bytes, list[bytes], list[dict]]:
    if not path.exists():
        return b"", [], []
    return _parse_log_bytes(path.read_bytes())


def _open_flags(*, create: bool) -> int:
    flags = os.O_RDWR | os.O_APPEND
    if create:
        flags |= os.O_CREAT
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    return flags


def _open_log_fd(path: Path, *, create: bool) -> int:
    return os.open(path, _open_flags(create=create), 0o644)


def _read_from_fd(fd: int) -> tuple[bytes, list[bytes], list[dict]]:
    os.lseek(fd, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    while True:
        buf = os.read(fd, 1 << 20)
        if not buf:
            break
        chunks.append(buf)
    return _parse_log_bytes(b"".join(chunks))


def _path_matches_fd(path: Path, fd: int) -> bool:
    try:
        path_stat = path.stat()
    except FileNotFoundError:
        path_stat = None
    return _same_file_stat(os.fstat(fd), path_stat)


def _sha256_fd_prefix(fd: int, size: int) -> tuple[str, int]:
    """SHA-256 of bytes [0, size) read through fd, and the count read (up to size + 1)."""
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    total = 0
    extra = 0
    while total < size:
        buf = os.read(fd, min(1 << 20, size - total))
        if not buf:
            break
        h.update(buf)
        total += len(buf)
    if total == size and os.read(fd, 1):
        extra = 1
    return h.hexdigest(), total + extra


def _write_line_fd(fd: int, line: bytes, expected_size: int, expected_sha256: str | None = None) -> None:
    current = os.fstat(fd).st_size
    if current != expected_size:
        raise TornTailError("log size changed while locked; nothing was appended")
    if expected_sha256 is not None:
        digest, seen = _sha256_fd_prefix(fd, expected_size)
        if seen != expected_size or digest != expected_sha256:
            raise TornTailError("log bytes changed while locked; nothing was appended")
    payload = line + b"\n"
    try:
        written = os.write(fd, payload)
    except OSError as exc:
        raise AppendIOError(_append_io_message("log write", exc)) from exc
    try:
        os.fsync(fd)
        after = os.fstat(fd).st_size
    except OSError as exc:
        raise AppendIOError(_append_io_message("log fsync", exc)) from exc
    if written != len(payload) or after != expected_size + len(payload):
        raise TornTailError(
            "log size mismatch after write; the line may already be on disk and the log may now "
            "hold a partial or full extra line; check the log before any retry"
        )


def _head(entries: list[dict]) -> str:
    if not entries:
        raise TornTailError("empty log")
    last = entries[-1]
    return f"{last['seq']}:{hashlib.sha256(jcs_bytes(last)).hexdigest()}"


def head_of(log_path: str | Path) -> str:
    verify_checker_pin()
    path = Path(log_path)
    raw, _, entries = _read_log(path)
    if not entries:
        if path.exists():
            raise TornTailError("empty log; there is no head yet")
        raise TornTailError("log not found; there is no head yet")
    pin = hashlib.sha256(jcs_bytes(entries[0])).hexdigest()
    _, code = check_log_bytes(raw, trust_root_pin=pin, mode="v0.5-canonical", optional_checks="none")
    if code == 20:
        raise TornTailError("complete log rejected by pinned checker")
    head = _head(entries)
    side = path.with_name(path.name + ".head")
    if side.exists() and side.read_bytes() != (head + chr(10)).encode("ascii"):
        raise TornTailError("sidecar head mismatch")
    return head


class FileLock:
    def __init__(self, path: Path):
        self.path = path
        self.file = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.file = open(self.path, "a+b")
        try:
            if os.name == "nt":
                import msvcrt
                self.file.seek(0)
                try:
                    msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError as exc:
                    raise LockError() from exc
            else:
                import fcntl
                try:
                    fcntl.flock(self.file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    raise LockError() from exc
        except Exception:
            self.file.close()
            raise
        return self

    def __exit__(self, *args):
        try:
            if os.name == "nt":
                import msvcrt
                self.file.seek(0)
                msvcrt.locking(self.file.fileno(), msvcrt.LK_UNLCK, 1)
        finally:
            self.file.close()


def _same_file_stat(a, b) -> bool:
    if a is None or b is None:
        return a is b
    if getattr(a, "st_ino", 0) and getattr(b, "st_ino", 0):
        return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
    return (a.st_dev, a.st_mtime_ns, a.st_size) == (b.st_dev, b.st_mtime_ns, b.st_size)


def _write_sidecar(path: Path, head: str) -> None:
    side = path.with_name(path.name + ".head")
    tmp = path.with_name(path.name + ".head.tmp")
    with open(tmp, "wb") as f:
        f.write((head + "\n").encode("ascii"))
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, side)
    if os.name != "nt":
        dfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


def _report_tuples(report: dict) -> set[tuple]:
    return {
        (d["task_id"], d["seq"], d["entry_type"], d["rule_code"], d["field_path"])
        for d in report.get("hold_details", [])
    }


def _validated_prefix_report(
    raw: bytes,
    entries: list[dict],
    *,
    repo_root=None,
    package_paths=None,
    tree_manifests=None,
    contracts=None,
) -> dict:
    pin = hashlib.sha256(jcs_bytes(entries[0])).hexdigest()
    report, code = check_log_bytes(
        raw,
        trust_root_pin=pin,
        mode="v0.5-canonical",
        optional_checks="none",
        repo_root=repo_root,
        package_paths=package_paths,
        tree_manifests=tree_manifests,
        contracts=contracts,
    )
    if code == 20:
        raise TornTailError("complete log rejected by pinned checker")
    return report


def _holds_allowed(entry_type: str, new: set[tuple]) -> bool:
    codes = {x[3] for x in new}
    if entry_type == "tripwire":
        return codes <= {"TRIPWIRE_HOLD", "TRIPWIRE_HOLD_LOG_WIDE"}
    if entry_type == "contest_ruling":
        return codes <= {"CONTEST_RULED_CODE_DEFECT_HOLD", "CONTEST_RULED_ESCALATED_HOLD"}
    if entry_type == "blast_radius":
        return codes == {"BLAST_POLICY_HOLD"} or not codes
    return False


def _task_entries(entries: list[dict], task_id: str) -> list[dict]:
    return [e for e in entries if e.get("task_id") == task_id]


def _missing_expiry_leases(entries: list[dict]) -> tuple[dict, set]:
    open_leases = {}
    flagged = set()
    for e in entries:
        tid = e.get("task_id")
        et = e.get("entry_type")
        lease_id = e.get("lease_id")
        closing = (tid, lease_id) if et in ("lease_expire", "lease_reclaim") and lease_id is not None else None
        for key, info in list(open_leases.items()):
            if key != closing and e.get("ts_ms", 0) > info["expires_at_ms"]:
                flagged.add(key)
        if et == "lease_grant" and lease_id is not None:
            exp = (e.get("body") or {}).get("expires_at_ms")
            if isinstance(exp, int) and not isinstance(exp, bool):
                open_leases[(tid, lease_id)] = {"expires_at_ms": exp}
        elif closing is not None:
            open_leases.pop(closing, None)
    return open_leases, flagged


def _closes_flagged_missing_expiry(entries: list[dict], entry: dict, prefix_report: dict) -> bool:
    key = (entry.get("task_id"), entry.get("lease_id"))
    if key[1] is None:
        return False
    open_leases, flagged = _missing_expiry_leases(entries)
    has_flag = any(
        d.get("task_id") == key[0] and d.get("rule_code") == "MISSING_EXPIRY"
        for d in prefix_report.get("hold_details", [])
    )
    return has_flag and key in open_leases and key in flagged


def _required_disclosed_reclaim_lease(entries: list[dict], task_id: str, disclosure: dict) -> str | None:
    mine = _task_entries(entries, task_id)
    disclosed_role = (disclosure.get("body") or {}).get("disclosed_to_role")
    ended = {
        e.get("lease_id")
        for e in mine
        if e.get("entry_type") in ("lease_expire", "lease_reclaim") and e.get("seq", -1) < disclosure.get("seq", -1)
    }
    held = [
        g for g in mine
        if g.get("entry_type") == "lease_grant"
        and g.get("seq", -1) < disclosure.get("seq", -1)
        and (g.get("body") or {}).get("holder_role") == disclosed_role
    ]
    still = [g for g in held if g.get("lease_id") not in ended]
    return still[-1].get("lease_id") if still else None


def _is_named_recovery(entries: list[dict], entry: dict, prefix_report: dict) -> bool:
    et = entry.get("entry_type")
    tid = entry.get("task_id")
    body = entry.get("body") or {}
    mine = _task_entries(entries, tid)
    if et in ("lease_expire", "lease_reclaim") and _closes_flagged_missing_expiry(entries, entry, prefix_report):
        return True
    if et == "lease_reclaim" and body.get("reason") == "DISCLOSED":
        if not mine or mine[-1].get("entry_type") != "failure_disclosure":
            return False
        required_lease = _required_disclosed_reclaim_lease(entries, tid, mine[-1])
        return required_lease is not None and entry.get("lease_id") == required_lease
    if et == "test_contest":
        return body.get("scope") == "TEST" and any(
            d.get("entry_type") == "failure_disclosure"
            and (d.get("body") or {}).get("tests_run_seq") == body.get("tests_run_seq")
            and (d.get("body") or {}).get("disclosed_to_role") == entry.get("role")
            for d in mine
        )
    if et == "contest_ruling":
        contest_seq = body.get("test_contest_seq")
        has_contest = any(
            c.get("entry_type") == "test_contest" and c.get("seq") == contest_seq
            for c in mine
        )
        already_ruled = any(
            r.get("entry_type") == "contest_ruling" and (r.get("body") or {}).get("test_contest_seq") == contest_seq
            for r in mine
        )
        return has_contest and not already_ruled
    if et == "tests_sealed":
        seals = [e for e in mine if e.get("entry_type") == "tests_sealed"]
        defect = any(
            r.get("entry_type") == "contest_ruling"
            and (r.get("body") or {}).get("ruling") == "TEST_DEFECT"
            and any(
                c.get("entry_type") == "test_contest"
                and c.get("seq") == (r.get("body") or {}).get("test_contest_seq")
                for c in mine
            )
            for r in mine
        )
        return (
            len(seals) == 1
            and defect
            and body.get("suite_padded_sha256") != (seals[0].get("body") or {}).get("suite_padded_sha256")
        )
    return False


def _is_hold_only_record(entry: dict) -> bool:
    """S3 Option 2: records that can only add or keep HOLDs, never move a task forward."""
    et = entry.get("entry_type")
    if et == "tripwire":
        return True
    return et == "gate_decision" and (entry.get("body") or {}).get("decision") == "HOLD"


def _policy(prefix_report: dict, cand_report: dict, entries: list[dict], entry: dict) -> set[tuple]:
    entry_type = entry["entry_type"]
    task_id = entry["task_id"]
    if cand_report["exit_code"] in (2, 3, 20):
        raise SelfCheckError("self-check rejected candidate", 20)
    new = _report_tuples(cand_report) - _report_tuples(prefix_report)
    if new and not _holds_allowed(entry_type, new):
        raise SelfCheckError("candidate introduces disallowed HOLD", 10)
    held = {t["task_id"] for t in prefix_report.get("tasks", []) if t.get("verdict") == "HOLD"}
    if task_id in held and not (_is_hold_only_record(entry) or _is_named_recovery(entries, entry, prefix_report)):
        raise SelfCheckError("ordinary append on held task", 10)
    return new


def _provider_key(provider, role: str) -> tuple[str, bytes]:
    key_id = provider.key_id(role)
    if not isinstance(key_id, str) or not re.fullmatch(r"ed25519:[0-9a-f]{64}", key_id):
        raise UsageError("provider returned bad key id")
    pub = bytes.fromhex(key_id[8:])
    if not ed25519_precheck_pub(pub):
        raise UsageError("provider returned bad public key")
    return key_id, pub


def _provider_sign(provider, role: str, message: bytes, pub: bytes) -> bytes:
    sig = provider.sign(role, message)
    if not isinstance(sig, bytes) or len(sig) != 64:
        raise UsageError("provider returned bad signature length")
    if not ed25519_precheck_sig(pub, sig):
        raise UsageError("provider returned bad signature encoding")
    return sig


def _root_body(entries: list[dict], entry_type: str, body: dict) -> dict:
    return body if entry_type == "trust_root" else entries[0]["body"]


def _validate_role_and_keys(
    entries, entry_type, role, body, key_id, allow_example_keys, schema_version=SCHEMA_VERSION
):
    root = _root_body(entries, entry_type, body)
    roles = root.get("roles", [])
    rec = next((r for r in roles if r.get("role") == role), None)
    if rec is None:
        raise UsageError("role is absent from trust root")
    if rec.get("key_id") != key_id:
        raise UsageError("provider key does not match trust root")
    role_table = V06_ALLOWED_ROLE_CLASSES if schema_version == SCHEMA_VERSION_V06 else ALLOWED_ROLE_CLASSES
    allowed = role_table.get(entry_type, frozenset())
    if rec.get("class") not in allowed:
        raise UsageError("role class cannot sign entry type")
    if not allow_example_keys:
        used = {r.get("key_id") for r in roles} | {key_id}
        owner_keys = {c.get("public_key") for c in root.get("owner_credentials", [])}
        if used & EXAMPLE_ONLY_KEY_IDS or owner_keys & EXAMPLE_ONLY_OWNER_PUBLIC_KEYS:
            raise UsageError("EXAMPLE-ONLY keys require the explicit test path")


def _unsigned_v05_schema(schema_version: str = SCHEMA_VERSION) -> dict:
    schema = copy.deepcopy(V04_SCHEMA)
    schema["properties"]["schema_version"]["const"] = schema_version
    schema["required"] = [name for name in schema["required"] if name != "sig"]
    return schema


def _validate_before_sign(unsigned: dict, trust_root_body: dict, *, seen_contract_pin: bool = False) -> None:
    sv = unsigned["schema_version"]
    et = unsigned["entry_type"]
    if sv == SCHEMA_VERSION_V06 and et in ("contract_pin", "hop"):
        from qorhub_replay.interface_gate import validate_v06_entry_syntax

        probe = dict(unsigned)
        probe["sig"] = "0" * 128
        v06_err = validate_v06_entry_syntax(
            probe, trust_root_body, seen_contract_pin=seen_contract_pin
        )
        if v06_err is not None:
            if v06_err[0] == "INTERFACE_CONTRACT_PIN_EXPIRED":
                raise SelfCheckError("contract_pin expired", 20)
            raise UsageError(f"v0.6 entry invalid: {v06_err[0]}")
    else:
        schema = _unsigned_v05_schema(sv)
        try:
            errors = validate_schema(unsigned, schema, schema)
        except (TypeError, ValueError, RecursionError) as exc:
            raise UsageError("entry schema invalid") from exc
        if errors:
            raise UsageError("entry schema invalid")
        probe = dict(unsigned)
        probe["sig"] = "0" * 128
    try:
        line = jcs_bytes(probe)
        parse_strict_json_bytes(line)
    except (StrictJsonError, TypeError, ValueError, RecursionError) as exc:
        raise UsageError("entry violates strict JSON caps") from exc
    if len(line) > PINNED_CAPS["max_line_bytes"] or unsigned["seq"] + 1 > PINNED_CAPS["max_entries"]:
        raise SelfCheckError("cap exceeded", 20)


def _build_unsigned(
    entries,
    role,
    entry_type,
    task_id,
    body,
    ts_ms,
    idem,
    lease_id,
    provider,
    allow_example_keys,
    schema_version=SCHEMA_VERSION,
):
    if not isinstance(ts_ms, int) or isinstance(ts_ms, bool) or abs(ts_ms) > PINNED_CAPS["safe_int_max"]:
        raise UsageError("ts_ms outside safe integer range")
    seq = len(entries)
    prev = ZERO_HASH if seq == 0 else hashlib.sha256(jcs_bytes(entries[-1])).hexdigest()
    if entries and ts_ms < entries[-1]["ts_ms"]:
        raise UsageError("ts_ms moves backward")
    key_id, pub = _provider_key(provider, role)
    _validate_role_and_keys(
        entries, entry_type, role, body, key_id, allow_example_keys, schema_version=schema_version
    )
    unsigned = {
        "schema_version": schema_version,
        "seq": seq,
        "ts_ms": ts_ms,
        "entry_type": entry_type,
        "task_id": task_id,
        "role": role,
        "key_id": key_id,
        "idempotency_key": idem,
        "lease_id": lease_id,
        "prev_hash": prev,
        "body": body,
    }
    trust_root_body = _root_body(entries, entry_type, body)
    seen_pin = any(e.get("entry_type") == "contract_pin" for e in entries)
    _validate_before_sign(unsigned, trust_root_body, seen_contract_pin=seen_pin)
    return unsigned, pub


def _sign_entry(unsigned, provider, role, pub):
    message = (unsigned["schema_version"] + "\x00").encode("ascii") + jcs_bytes(unsigned)
    sig = _provider_sign(provider, role, message, pub)
    entry = dict(unsigned)
    entry["sig"] = sig.hex()
    line = jcs_bytes(entry)
    if len(line) > PINNED_CAPS["max_line_bytes"] or unsigned["seq"] + 1 > PINNED_CAPS["max_entries"]:
        raise SelfCheckError("cap exceeded", 20)
    return entry, line


def _build(
    entries,
    role,
    entry_type,
    task_id,
    body,
    ts_ms,
    idem,
    lease_id,
    provider,
    allow_example_keys,
    schema_version=SCHEMA_VERSION,
):
    unsigned, pub = _build_unsigned(
        entries,
        role,
        entry_type,
        task_id,
        body,
        ts_ms,
        idem,
        lease_id,
        provider,
        allow_example_keys,
        schema_version=schema_version,
    )
    return _sign_entry(unsigned, provider, role, pub)


def _selfcheck(
    rawprefix,
    entries,
    entry,
    line,
    require_head=None,
    prefix_report=None,
    *,
    repo_root=None,
    package_paths=None,
    tree_manifests=None,
    contracts=None,
):
    pin = hashlib.sha256(jcs_bytes(entries[0] if entries else entry)).hexdigest()
    if entries:
        if prefix_report is None:
            prefix_report = _validated_prefix_report(
                rawprefix,
                entries,
                repo_root=repo_root,
                package_paths=package_paths,
                tree_manifests=tree_manifests,
                contracts=contracts,
            )
    else:
        prefix_report = {"hold_details": [], "tasks": [], "exit_code": 12}
    hw = parse_high_water(require_head) if require_head else None
    cand_report, _ = check_log_bytes(
        rawprefix + line + b"\n",
        trust_root_pin=pin,
        mode="v0.5-canonical",
        optional_checks="none",
        high_water=hw,
        repo_root=repo_root,
        package_paths=package_paths,
        tree_manifests=tree_manifests,
        contracts=contracts,
    )
    _policy(prefix_report, cand_report, entries, entry)
    return cand_report


def append_entry(log_path, *, role, entry_type, task_id, body, key_provider, ts_ms, idempotency_key,
                 lease_id=None, require_head=None, test_skip_require_head=False, confirm_pin=None,
                 trust_root_pin=None, allow_example_keys=False, schema_version=None,
                 repo_root=None, package_paths=None, tree_manifests=None, contracts=None):
    verify_checker_pin()
    path = Path(log_path)
    if not idempotency_key:
        raise UsageError("idempotency_key is required")
    if schema_version is not None and schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise UsageError("unsupported schema_version")
    if entry_type in ("approval", "contract_pin") and body.get("webauthn", {}).get("alg") == -7:
        raise UsageError("ES256 embedding refused")
    lock = FileLock(path.with_name(path.name + ".lock"))
    with lock:
        log_fd = None
        try:
            if path.exists():
                log_fd = _open_log_fd(path, create=False)
                if not _path_matches_fd(path, log_fd):
                    raise TornTailError("log path changed while locked")
                raw, _, entries = _read_from_fd(log_fd)
                if not _path_matches_fd(path, log_fd):
                    raise TornTailError("log path changed while locked")
            else:
                raw, entries = b"", []

            prefix_report = None
            if entry_type == "trust_root":
                if entries or raw:
                    raise UsageError("init requires an empty log")
                target_sv = SCHEMA_VERSION if schema_version is None else schema_version
            else:
                if not entries:
                    raise TornTailError("empty log")
                existing_sv = entries[0]["schema_version"]
                if existing_sv not in SUPPORTED_SCHEMA_VERSIONS:
                    raise UsageError("unsupported existing log schema_version")
                if schema_version is not None and schema_version != existing_sv:
                    raise UsageError("schema_version mismatch with existing log")
                target_sv = existing_sv
                prefix_report = _validated_prefix_report(
                    raw,
                    entries,
                    repo_root=repo_root,
                    package_paths=package_paths,
                    tree_manifests=tree_manifests,
                    contracts=contracts,
                )
                current = _head(entries)
                if require_head is None and not test_skip_require_head:
                    raise UsageError("require-head is required")
                if require_head is not None:
                    try:
                        parse_high_water(require_head)
                    except ValueError as exc:
                        raise UsageError("bad require-head") from exc

            if entry_type in ("contract_pin", "hop") and target_sv != SCHEMA_VERSION_V06:
                raise UsageError("contract_pin and hop require qorhub.log.v0.6")

            unsigned, pub = _build_unsigned(
                entries, role, entry_type, task_id, body, ts_ms, idempotency_key,
                lease_id, key_provider, allow_example_keys, schema_version=target_sv,
            )

            if entries:
                last = entries[-1]
                if last["idempotency_key"] == idempotency_key:
                    retry_unsigned = dict(unsigned)
                    retry_unsigned["seq"] = last["seq"]
                    retry_unsigned["prev_hash"] = last["prev_hash"]
                    last_unsigned = {k: v for k, v in last.items() if k != "sig"}
                    if jcs_bytes(last_unsigned) == jcs_bytes(retry_unsigned):
                        head = _head(entries)
                        if require_head is not None and not test_skip_require_head:
                            prior_head = _head(entries[:-1]) if len(entries) > 1 else None
                            if require_head not in {head, prior_head}:
                                raise SelfCheckError("require-head mismatch", 20)
                        _write_sidecar(path, head)
                        return {
                            "seq": last["seq"],
                            "sha256": hashlib.sha256(jcs_bytes(last)).hexdigest(),
                            "head": head,
                        }
                    raise SelfCheckError("same idempotency key with different fields", 10)
                if require_head != current and not test_skip_require_head:
                    raise SelfCheckError("require-head mismatch", 20)

            if entry_type == "trust_root":
                pin = None
            else:
                pin = hashlib.sha256(jcs_bytes(entries[0])).hexdigest()
                if trust_root_pin is not None:
                    try:
                        parse_trust_root_pin(trust_root_pin)
                    except ValueError as exc:
                        raise UsageError("bad trust-root pin") from exc
                    if trust_root_pin != pin:
                        raise SelfCheckError("trust-root pin mismatch", 20)

            entry, line = _sign_entry(unsigned, key_provider, role, pub)

            if entry_type == "trust_root":
                pin = hashlib.sha256(line).hexdigest()
                if trust_root_pin is not None:
                    try:
                        parse_trust_root_pin(trust_root_pin)
                    except ValueError as exc:
                        raise UsageError("bad trust-root pin") from exc
                    if trust_root_pin != pin:
                        raise SelfCheckError("trust-root pin mismatch", 20)

            _selfcheck(
                raw,
                entries,
                entry,
                line,
                require_head,
                prefix_report,
                repo_root=repo_root,
                package_paths=package_paths,
                tree_manifests=tree_manifests,
                contracts=contracts,
            )

            if entry_type == "trust_root":
                candidate_pin = pin
                candidate_head = f"0:{pin}"
                if confirm_pin is None:
                    raise ConfirmPinError(candidate_pin, candidate_head, True)
                try:
                    parse_trust_root_pin(confirm_pin)
                except ValueError as exc:
                    raise UsageError("bad confirm-pin") from exc
                if confirm_pin != candidate_pin:
                    raise ConfirmPinError(candidate_pin, candidate_head, False)

            if log_fd is None:
                log_fd = _open_log_fd(path, create=True)
            if not _path_matches_fd(path, log_fd):
                raise TornTailError("log path changed while locked")
            if entry_type == "trust_root" and os.fstat(log_fd).st_size > 0:
                raise UsageError("init requires an empty log")
            existed = os.fstat(log_fd).st_size > 0
            _write_line_fd(log_fd, line, len(raw), hashlib.sha256(raw).hexdigest())
            head = _head(entries + [entry])
            try:
                if not existed and os.name != "nt":
                    dfd = os.open(path.parent, os.O_RDONLY)
                    try:
                        os.fsync(dfd)
                    finally:
                        os.close(dfd)
                _write_sidecar(path, head)
            except OSError as exc:
                raise AppendIOError(_append_io_message("directory fsync or head sidecar update", exc)) from exc
            return {
                "seq": entry["seq"],
                "sha256": hashlib.sha256(line).hexdigest(),
                "head": head,
                "pin": pin if entry_type == "trust_root" else None,
            }
        finally:
            if log_fd is not None:
                os.close(log_fd)


def load_provider(spec: str):
    mod = importlib.import_module(spec)

    class Provider:
        def key_id(self, role):
            return mod.key_id(role)

        def sign(self, role, message):
            return mod.sign(role, message)

    return Provider()
