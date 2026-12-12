"""Advisory replay evidence, separate from the signed lesson lifecycle.

Read qorhub_lessons.jsonl from a trusted replay producer. This does not verify
signatures or promote lessons. Only reason digests leave the ingestion boundary.
"""

import hashlib
import json
from collections import Counter
from pathlib import Path

from .brief import estimate_tokens, render_rule
from .constants import SEVERITY_RANK, SHA256_RE

SLOTS = {
    "hid_inputs", "imu_volatile", "hdmi_audio_onset", "haptics_rumble",
    "optical_flow", "hud_events",
}
SEVERITY = {"FAIL": "HIGH", "ABSTAIN_UNCERTAIN": "MEDIUM", "NOT_SCORABLE": "LOW"}
RAW_KEYS = {"raw_imu_samples", "imu_samples", "gyro_samples", "accel_samples"}


def _object(pairs):
    # Called for nested objects too, before duplicate names can hide fields.
    result = {}
    for name, value in pairs:
        if name in RAW_KEYS:
            raise ValueError("RAW_BIOMETRIC_FORBIDDEN")
        if name in result:
            raise ValueError("DUPLICATE_KEY")
        result[name] = value
    return result


def _reject_float(_):
    raise ValueError("FLOAT_FORBIDDEN")


def _key(line: bytes):
    try:
        row = json.loads(line.decode("utf-8"), object_pairs_hook=_object,
                         parse_float=_reject_float, parse_constant=_reject_float)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("INVALID_JSON") from None
    if not isinstance(row, dict):
        raise ValueError("INVALID_RECORD")
    parent = row.get("parent_receipt_jcs_sha256")
    slot, status, reason = row.get("slot"), row.get("status"), row.get("reason")
    if not isinstance(parent, str) or not SHA256_RE.fullmatch(parent):
        raise ValueError("INVALID_PARENT")
    if not isinstance(slot, str) or slot not in SLOTS:
        raise ValueError("INVALID_SLOT")
    if not isinstance(status, str) or status not in SEVERITY:
        raise ValueError("INVALID_STATUS")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("INVALID_REASON")
    try:
        reason.encode("utf-8")
    except UnicodeError:
        raise ValueError("INVALID_REASON") from None
    return slot, status, reason


def ingest_sidecar_lessons(path: str | Path) -> list[dict]:
    """Aggregate across receipts, ranking by severity, frequency, then stable ID."""
    counts = Counter()
    with Path(path).open("rb") as source:
        for number, line in enumerate(source, 1):
            try:
                counts[_key(line)] += 1
            except ValueError as exc:
                raise ValueError(f"row {number}: {exc}") from None

    lessons = []
    for key, count in counts.items():
        slot, status, _ = key
        digest = hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()
        lessons.append({
            "lesson_id": digest, "severity": SEVERITY[status], "slot": slot,
            "status": status, "evidence_count": count,
            "rule": f"Recheck {slot} before scoring: {status} ({count} observations).",
        })
    return sorted(lessons, key=lambda r: (
        -SEVERITY_RANK[r["severity"]], -r["evidence_count"], r["lesson_id"]))


def sidecar_preflight(path: str | Path) -> dict:
    """Render a ranked prefix using the graph estimator, including separators."""
    lessons = ingest_sidecar_lessons(path)
    rules = []
    text = ""
    for lesson in lessons:
        line = render_rule(lesson["lesson_id"], lesson)
        candidate = f"{text}\n{line}" if text else line
        if estimate_tokens(candidate) > 500:
            break
        rules.append({**lesson, "line": line, "estimated_tokens": estimate_tokens(line)})
        text = candidate
    return {
        "schema": "qorhub.graph.sidecar_preflight.v1", "max_tokens": 500,
        "included_count": len(rules), "dropped_count": len(lessons) - len(rules),
        "rules": rules, "brief_text": text, "estimated_tokens": estimate_tokens(text),
    }
