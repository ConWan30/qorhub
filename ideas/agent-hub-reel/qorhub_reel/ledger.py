"""Per-head monotonic evidence ledger ``qorhub.ledger.v0`` (append-only, signed, hash-chained JSONL).

Each line is ``jcs_bytes(line) + b"\\n"``. Non-canonical bytes are rejected.

* ``prev_hash`` of line 0 is 64 zeros; of line i it is ``sha256`` of the exact
  bytes of line i-1 without its trailing newline.
* ``sig`` is Ed25519 (hex) over ``jcs_bytes(line without sig)``.
* Per ``(head_sha, item)`` the state moves ``UNSEEN -> PASS`` or
  ``UNSEEN -> FAIL`` only. ``FAIL`` is absorbing for the whole head: no line
  for that head may follow it. ``TRIPWIRE`` lines must be ``FAIL``.
* ``NA`` only for ``REEL_AUTHOR`` / ``REEL_REPRODUCED`` with a reason_code.
* ``CON_WORD`` lines carry a ``con_word`` object (action, exact quote,
  timestamp with zone, message id). They are recorded and never create
  eligibility. One per ``(head, action)``; a reused message id is rejected
  with ``APPROVAL_REUSE``.

A hash chain alone cannot detect a ledger cut short at a line boundary: any
prefix of a valid chain is itself a valid chain. The verification path
(``merge_eligible`` and ``ledger-check``) therefore requires a committed
anchor: ``expected_tip`` (sha256 of the last line) or ``expected_len``
(line count). The anchor must be an independently committed value, not
computed from the bytes under check. If neither is supplied, verification
fails closed with ``LEDGER_ANCHOR_REQUIRED``. A mismatch is
``LEDGER_TRUNCATED``. ``parse_ledger`` still accepts an unanchored prefix so
``append_line`` can build the next line.

``REVIEW_VERDICT`` for a head is rejected unless a ``REEL_REPRODUCED`` line
for that head already appears (``LEDGER_REPRODUCE_ORDER``). ``merge_eligible``
recomputes ``reproduces(author, reproducer, pins)`` and requires a match
before it trusts a ``REVIEW_VERDICT`` whose ``REEL_REPRODUCED`` is ``PASS``.
Missing inputs or a failed compare is ``REEL_REPRODUCE_UNCONFIRMED`` and the
verdict is ignored. Signed ``NA`` on the reel items skips the recompute.
The procedural "reviewer did not open the author's manifest first" part is
not cryptographic.

Signatures show only which key signed a line; which keys are trusted is the
caller's choice via ``trusted_key_ids`` (no new trust-root pin is added by
this task).
"""

from __future__ import annotations

import os
import re

from .canon import (
    HEX40_RE, HEX64_RE, HEX128_RE, KEY_ID_RE, ZERO64, SchemaError, find_secret_shape, is_int,
    jcs_bytes, require_exact_keys, sha256_hex, strict_load, walk_strings,
)
from .compare import reproduces
from .keys import verify_key_id_sig

LEDGER_SCHEMA = "qorhub.ledger.v0"
REQUIRED_ITEMS = (
    "SCOPE_OK", "FROZEN_CLEAN", "WORDING_CLEAN", "AUTHOR_EMAIL_OK", "DRAFT_STATE_OK",
    "SUITES_GREEN", "REEL_AUTHOR", "REEL_REPRODUCED", "REVIEW_VERDICT",
)
ITEMS = REQUIRED_ITEMS + ("CON_WORD", "TRIPWIRE")
NA_ALLOWED = ("REEL_AUTHOR", "REEL_REPRODUCED")
STATUSES = ("PASS", "FAIL", "NA")
REASON_RE = re.compile(r"\A[A-Z0-9_]{0,64}\Z")
ROLE_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,47}\Z")
TASK_RE = re.compile(r"\AT-[0-9]{4}\Z")
TS_ZONE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?(Z|[+-]\d{2}:\d{2})\Z")
ACTION_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,31}\Z")
MSG_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}\Z")

BASE_FIELDS = {"idx", "task_id", "head_sha", "item", "status", "reason_code", "artifact_sha256",
               "signer_role", "key_id", "prev_hash", "sig"}


class LedgerError(ValueError):
    def __init__(self, code: str, idx, message: str):
        super().__init__(f"{code} at line {idx}: {message}")
        self.code = code
        self.idx = idx
        self.message = message


def _validate_line_shape(line, idx):
    c = "LEDGER_SCHEMA"
    try:
        optional = {"con_word"} if isinstance(line, dict) and line.get("item") == "CON_WORD" else set()
        require_exact_keys(line, BASE_FIELDS, optional, "", c)
        if line["item"] == "CON_WORD" and "con_word" not in line:
            raise SchemaError(c, "/con_word", "CON_WORD lines need a con_word object")
    except SchemaError as exc:
        raise LedgerError(c, idx, exc.message) from None
    def bad(msg):
        raise LedgerError(c, idx, msg)
    if not is_int(line["idx"]) or line["idx"] != idx:
        bad("idx must equal the line number")
    if not isinstance(line["task_id"], str) or not TASK_RE.fullmatch(line["task_id"]):
        bad("task_id must look like T-0000")
    if not isinstance(line["head_sha"], str) or not HEX40_RE.fullmatch(line["head_sha"]):
        bad("head_sha must be 40 lowercase hex")
    if line["item"] not in ITEMS:
        bad(f"unknown item {line['item']!r}")
    if line["status"] not in STATUSES:
        bad("status must be PASS, FAIL or NA")
    if not isinstance(line["reason_code"], str) or not REASON_RE.fullmatch(line["reason_code"]):
        bad("reason_code must be [A-Z0-9_]{0,64}")
    a = line["artifact_sha256"]
    if a is not None and (not isinstance(a, str) or not HEX64_RE.fullmatch(a)):
        bad("artifact_sha256 must be 64 lowercase hex or null")
    if not isinstance(line["signer_role"], str) or not ROLE_RE.fullmatch(line["signer_role"]):
        bad("bad signer_role")
    if not isinstance(line["key_id"], str) or not KEY_ID_RE.fullmatch(line["key_id"]):
        bad("key_id must be ed25519:<64 hex>")
    if not isinstance(line["prev_hash"], str) or not HEX64_RE.fullmatch(line["prev_hash"]):
        bad("prev_hash must be 64 lowercase hex")
    if not isinstance(line["sig"], str) or not HEX128_RE.fullmatch(line["sig"]):
        bad("sig must be 128 lowercase hex")
    st, item = line["status"], line["item"]
    if st == "NA" and (item not in NA_ALLOWED or not line["reason_code"]):
        bad("NA is allowed only for REEL_AUTHOR / REEL_REPRODUCED and only with a reason_code")
    if st == "FAIL" and not line["reason_code"]:
        bad("FAIL needs a reason_code")
    if item == "TRIPWIRE" and (st != "FAIL" or not line["reason_code"]):
        bad("TRIPWIRE lines must be FAIL with a reason_code")
    if item == "CON_WORD":
        cw = line["con_word"]
        try:
            require_exact_keys(cw, {"action", "quote", "ts", "message_id"}, set(), "/con_word", c)
        except SchemaError as exc:
            raise LedgerError(c, idx, exc.message) from None
        if st != "PASS":
            bad("CON_WORD lines record a word and must be PASS")
        if not isinstance(cw["action"], str) or not ACTION_RE.fullmatch(cw["action"]):
            bad("con_word.action must be an upper-case action name")
        if not isinstance(cw["quote"], str) or not cw["quote"].strip():
            bad("con_word.quote must be the exact non-empty quote")
        if not isinstance(cw["ts"], str) or not TS_ZONE_RE.fullmatch(cw["ts"]):
            bad("con_word.ts must be an ISO-8601 timestamp with a zone")
        if not isinstance(cw["message_id"], str) or not MSG_ID_RE.fullmatch(cw["message_id"]):
            bad("bad con_word.message_id")
    for s in walk_strings(line):
        if find_secret_shape(s):
            raise LedgerError("LEDGER_SECRET_SHAPE", idx, "line contains a secret-shaped string")


def line_signing_bytes(line: dict) -> bytes:
    return jcs_bytes({k: v for k, v in line.items() if k != "sig"})


def parse_ledger(data: bytes, *, expected_len=None, expected_tip=None, trusted_key_ids=None) -> list:
    """Strictly parse and check the whole ledger. Raises LedgerError on the first violation."""
    if not isinstance(data, (bytes, bytearray)):
        raise LedgerError("LEDGER_SCHEMA", 0, "ledger must be bytes")
    data = bytes(data)
    for s in (data.decode("utf-8", "replace"),):
        if find_secret_shape(s):
            raise LedgerError("LEDGER_SECRET_SHAPE", None, "ledger contains a secret-shaped string")
    if data and not data.endswith(b"\n"):
        raise LedgerError("LEDGER_SCHEMA", None, "ledger must end with a newline (partial last line?)")
    raw_lines = data.split(b"\n")[:-1] if data else []
    lines = []
    prev = ZERO64
    state = {}          # (head, item[, action]) -> status
    dead_heads = set()  # heads with a FAIL
    used_msg = set()
    for idx, raw in enumerate(raw_lines):
        if b"\r" in raw or not raw:
            raise LedgerError("LEDGER_SCHEMA", idx, "blank line or CR")
        try:
            line = strict_load(raw, "LEDGER_SCHEMA")
        except SchemaError as exc:
            raise LedgerError("LEDGER_SCHEMA", idx, exc.message) from None
        _validate_line_shape(line, idx)
        if jcs_bytes(line) != raw:
            raise LedgerError("LEDGER_SCHEMA", idx, "line is not canonical JCS bytes")
        if line["prev_hash"] != prev:
            raise LedgerError("LEDGER_CHAIN", idx, "prev_hash does not match the previous line")
        if not verify_key_id_sig(line["key_id"], line_signing_bytes(line), line["sig"]):
            raise LedgerError("LEDGER_BAD_SIG", idx, "signature does not verify")
        if trusted_key_ids is not None and line["key_id"] not in trusted_key_ids:
            raise LedgerError("LEDGER_BAD_SIG", idx, "signing key not in trusted_key_ids")
        head, item = line["head_sha"], line["item"]
        if head in dead_heads:
            raise LedgerError("LEDGER_AFTER_FAIL", idx, "FAIL is absorbing; no line may follow it for this head")
        if item == "REVIEW_VERDICT" and (head, "REEL_REPRODUCED") not in state:
            raise LedgerError(
                "LEDGER_REPRODUCE_ORDER", idx,
                "REEL_REPRODUCED must appear before REVIEW_VERDICT for this head",
            )
        if item == "CON_WORD":
            key = (head, item, line["con_word"]["action"])
            if line["con_word"]["message_id"] in used_msg:
                raise LedgerError("APPROVAL_REUSE", idx, "a CON_WORD message id may cover one action at one head only")
        elif item == "TRIPWIRE":
            key = (head, item, idx)
        else:
            key = (head, item)
        if key in state:
            raise LedgerError("LEDGER_NOT_MONOTONIC", idx, "a second line for the same (head, item)")
        state[key] = line["status"]
        if item == "CON_WORD":
            used_msg.add(line["con_word"]["message_id"])
        if line["status"] == "FAIL":
            dead_heads.add(head)
        lines.append(line)
        prev = sha256_hex(raw)
    if expected_len is not None and len(lines) != expected_len:
        raise LedgerError("LEDGER_TRUNCATED", len(lines), f"expected {expected_len} lines, found {len(lines)}")
    if expected_tip is not None and (not lines and expected_tip != ZERO64 or lines and prev != expected_tip):
        raise LedgerError("LEDGER_TRUNCATED", len(lines), "tip hash does not match expected_tip")
    return lines


def tip_hash(data: bytes) -> str:
    """sha256 of the last line's bytes (64 zeros for an empty ledger). Also the next prev_hash."""
    lines = bytes(data).split(b"\n")[:-1] if data else []
    return sha256_hex(lines[-1]) if lines else ZERO64


def make_line(existing: bytes, fields: dict, key_provider) -> bytes:
    """Build, sign and fully check the next line against ``existing``. Returns the line bytes (with LF)."""
    allowed = {"task_id", "head_sha", "item", "status", "reason_code", "artifact_sha256", "signer_role", "con_word"}
    extra = set(fields) - allowed
    if extra:
        raise LedgerError("LEDGER_SCHEMA", None, f"unknown field(s): {sorted(extra)}")
    for s in walk_strings(fields):
        if find_secret_shape(s):
            raise LedgerError("LEDGER_SECRET_SHAPE", None, "entry contains a secret-shaped string")
    prior = parse_ledger(existing)
    line = dict(fields)
    line.setdefault("artifact_sha256", None)
    line.setdefault("reason_code", "")
    line["idx"] = len(prior)
    line["prev_hash"] = tip_hash(existing)
    role = line.get("signer_role")
    if not isinstance(role, str) or not ROLE_RE.fullmatch(role):
        raise LedgerError("LEDGER_SCHEMA", None, "bad signer_role")
    line["key_id"] = key_provider.key_id(role)
    line["sig"] = "0" * 128
    _validate_line_shape(line, line["idx"])
    line["sig"] = key_provider.sign(role, line_signing_bytes(line)).hex()
    raw = jcs_bytes(line) + b"\n"
    parse_ledger(bytes(existing) + raw)  # monotonic / reuse / chain rules
    return raw


def append_line(path, fields: dict, key_provider) -> dict:
    """Append one checked line to the ledger file at ``path`` (created if missing). Refuses symlinks."""
    if os.path.islink(path):
        raise LedgerError("LEDGER_PATH", None, "ledger path is a symlink")
    if os.path.lexists(path) and not os.path.isfile(path):
        raise LedgerError("LEDGER_PATH", None, "ledger path is not a regular file")
    existing = b""
    if os.path.exists(path):
        with open(path, "rb") as fh:
            existing = fh.read()
    raw = make_line(existing, fields, key_provider)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o644)
    try:
        if os.fstat(fd).st_size != len(existing):
            raise LedgerError("LEDGER_RACE", None, "ledger changed while appending; nothing written")
        os.write(fd, raw)
    finally:
        os.close(fd)
    return strict_load(raw, "LEDGER_SCHEMA")


def _anchor_missing(expected_len, expected_tip) -> bool:
    return expected_len is None and expected_tip is None


def _recompute_reproducer(author, reproducer, pins, head_sha, author_line, repro_line) -> bool:
    """Recompute reproduces() for this head. Fail closed on any missing or bad input."""
    if author is None or reproducer is None or pins is None:
        return False
    try:
        if isinstance(pins, (bytes, bytearray)):
            pins = strict_load(bytes(pins), "PINS_SCHEMA")
        if not isinstance(pins, dict) or pins.get("head_sha") != head_sha:
            return False
        for line, blob in ((author_line, author), (repro_line, reproducer)):
            expected = line.get("artifact_sha256")
            if expected is not None:
                raw = blob if isinstance(blob, (bytes, bytearray)) else None
                if raw is None:
                    from .manifest import manifest_bytes
                    raw = manifest_bytes(blob)
                if sha256_hex(raw) != expected:
                    return False
        ok, _codes = reproduces(author, reproducer, pins)
        return bool(ok)
    except (LedgerError, SchemaError, ValueError, TypeError, KeyError, OSError):
        return False


def merge_eligible(ledger_bytes: bytes, head_sha: str, *, expected_len=None, expected_tip=None,
                   trusted_key_ids=None, author=None, reproducer=None, pins=None) -> tuple[bool, list, list]:
    """Pure function of the ledger bytes, the head, a committed tip/length
    anchor, and (when a PASS reel must be confirmed) the author/reproducer
    manifests and pins: (eligible, missing_items, failed_items).

    True iff every required item is PASS (or signed NA where allowed) for this
    head, none is FAIL, and no TRIPWIRE line exists for this head. Lines for
    other heads never count. CON_WORD lines are ignored here. An invalid ledger
    is never eligible: it returns every required item as missing and
    ``LEDGER_INVALID:<code>`` in failed_items.

    Verification requires ``expected_len`` or ``expected_tip`` (a committed
    anchor, not a hash of the bytes under check). Without one, the result is
    ``LEDGER_INVALID:LEDGER_ANCHOR_REQUIRED``.

    Before a ``REVIEW_VERDICT`` is trusted, a ``REEL_REPRODUCED`` line for this
    head must already appear, and if that line is ``PASS``, ``reproduces()`` is
    recomputed against the supplied manifests and must match. Otherwise the
    verdict is ignored and ``REEL_REPRODUCE_UNCONFIRMED`` is reported.
    """
    if _anchor_missing(expected_len, expected_tip):
        return False, list(REQUIRED_ITEMS), ["LEDGER_INVALID:LEDGER_ANCHOR_REQUIRED"]
    try:
        lines = parse_ledger(ledger_bytes, expected_len=expected_len, expected_tip=expected_tip,
                             trusted_key_ids=trusted_key_ids)
    except LedgerError as exc:
        return False, list(REQUIRED_ITEMS), [f"LEDGER_INVALID:{exc.code}"]
    if not isinstance(head_sha, str) or not HEX40_RE.fullmatch(head_sha):
        return False, list(REQUIRED_ITEMS), ["HEAD_INVALID"]
    head_lines = [ln for ln in lines if ln["head_sha"] == head_sha]
    idx_repro = next((ln["idx"] for ln in head_lines if ln["item"] == "REEL_REPRODUCED"), None)
    idx_verdict = next((ln["idx"] for ln in head_lines if ln["item"] == "REVIEW_VERDICT"), None)
    if idx_verdict is not None and (idx_repro is None or idx_repro >= idx_verdict):
        return False, list(REQUIRED_ITEMS), ["LEDGER_INVALID:LEDGER_REPRODUCE_ORDER"]
    trust_verdict = False
    unconfirmed = False
    if idx_verdict is not None:
        repro_line = next(ln for ln in head_lines if ln["item"] == "REEL_REPRODUCED")
        if repro_line["status"] == "NA":
            trust_verdict = True
        elif repro_line["status"] == "PASS":
            author_line = next((ln for ln in head_lines if ln["item"] == "REEL_AUTHOR"), None)
            if _recompute_reproducer(author, reproducer, pins, head_sha, author_line or {}, repro_line):
                trust_verdict = True
            else:
                unconfirmed = True
    status = {}
    failed = []
    tripwire = False
    for ln in head_lines:
        if ln["item"] == "CON_WORD":
            continue
        if ln["item"] == "TRIPWIRE":
            tripwire = True
            continue
        if ln["item"] == "REVIEW_VERDICT" and not trust_verdict:
            continue
        status[ln["item"]] = ln["status"]
        if ln["status"] == "FAIL":
            failed.append(ln["item"])
    missing = [it for it in REQUIRED_ITEMS if status.get(it) not in ("PASS", "NA")]
    missing = [it for it in missing if it not in failed]
    if tripwire:
        failed.append("TRIPWIRE")
    if unconfirmed:
        failed.append("REEL_REPRODUCE_UNCONFIRMED")
    ok = not missing and not failed
    return ok, missing, failed
