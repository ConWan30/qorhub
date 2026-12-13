#!/usr/bin/env python3
"""Offline Stage 02 Track B sidecar issuer and Ed25519 keygen CLI (qortrio.sidecar.v1).

Zero network calls, zero telemetry, fail-closed validation.
Compatible with crates/qor-verify-core, web/check/, and actions/qorhub-verify.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

try:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError:  # pragma: no cover - qorhub_issue handles CRYPTO_BACKEND_MISSING
    Encoding = None  # type: ignore[assignment]
    PublicFormat = None  # type: ignore[assignment]

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from qorhub_issue import (  # noqa: E402
    IssueError,
    _acquire_log_lock,
    _atomic_write_bytes,
    _load_private_key,
    _resolve_lock_timeout_sec,
    cmd_keygen,
    jcs_bytes,
    parse_strict_json_bytes,
    sha256_hex,
)

RECEIPT_SCHEMA_V0 = "qor-receipt/v0"
SIDECAR_SCHEMA_V1 = "qortrio.sidecar.v1"
SIDECAR_SIGNING_DOMAIN = b"qortrio.sidecar.v1\n"

FORBIDDEN_BIOMETRIC_KEYS = frozenset(
    {"raw_imu_samples", "imu_samples", "gyro_samples", "accel_samples"}
)
REQUIRED_CORRELATION_KEYS = (
    "hid_inputs",
    "imu_volatile",
    "hdmi_audio_onset",
    "haptics_rumble",
    "optical_flow",
    "hud_events",
)
ALLOWED_TOP_LEVEL_KEYS = frozenset(
    {
        "schema",
        "parent_receipt_jcs_sha256",
        "clock_sync",
        "imu_privacy",
        "correlations",
        "key_id",
        "sig",
    }
)
ALLOWED_CORR_FIELDS = frozenset(
    {"status", "confidence_bps", "sample_count", "offset_us", "reason"}
)
VALID_TRANSPORTS = frozenset({"usb_0x01", "bt_0x31"})
VALID_STATUSES = frozenset({"PASS", "FAIL", "ABSTAIN_UNCERTAIN", "NOT_SCORABLE"})
MAX_REASON_BYTES = 65_536
REQUIRED_RECEIPT_TOP_KEYS = frozenset(
    {
        "schema",
        "match",
        "result",
        "players",
        "referee",
        "challenges",
        "checkpoints",
        "agreement",
        "signals",
        "trust_tier",
        "signatures",
    }
)
OPTIONAL_RECEIPT_TOP_KEYS = frozenset({"review"})


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _scan_forbidden_biometrics(value: object) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if k in FORBIDDEN_BIOMETRIC_KEYS:
                raise IssueError(
                    "RAW_BIOMETRIC_FORBIDDEN",
                    f"Forbidden raw biometric key present: {k!r}",
                )
            _scan_forbidden_biometrics(v)
    elif isinstance(value, list):
        for item in value:
            _scan_forbidden_biometrics(item)


def _validate_clock_sync(val: object) -> dict[str, object]:
    if not isinstance(val, dict) or len(val) != 3:
        raise IssueError("CLOCK_SYNC_INVALID", "clock_sync must be an exact 3-key object.")
    warmup = val.get("warmup_frames_dropped")
    if not _is_strict_int(warmup) or warmup < 10:
        raise IssueError("CLOCK_SYNC_INVALID", "warmup_frames_dropped must be an integer >= 10.")
    drift = val.get("drift_ppm")
    if not _is_strict_int(drift) or not (-5000 <= drift <= 5000):
        raise IssueError("CLOCK_SYNC_INVALID", "drift_ppm must be an integer in -5000..=5000.")
    transport = val.get("hid_transport")
    if not isinstance(transport, str) or transport not in VALID_TRANSPORTS:
        raise IssueError("CLOCK_SYNC_INVALID", "hid_transport must be 'usb_0x01' or 'bt_0x31'.")
    return {
        "drift_ppm": drift,
        "hid_transport": transport,
        "warmup_frames_dropped": warmup,
    }


def _validate_imu_privacy(val: object) -> dict[str, object]:
    if not isinstance(val, dict) or len(val) != 2:
        raise IssueError("IMU_PRIVACY_INVALID", "imu_privacy must be an exact 2-key object.")
    ring_ms = val.get("ring_buffer_ms")
    if not _is_strict_int(ring_ms) or not (1 <= ring_ms <= 3000):
        raise IssueError("IMU_PRIVACY_INVALID", "ring_buffer_ms must be an integer in 1..=3000.")
    zeroized = val.get("zeroized")
    if zeroized is not True:
        raise IssueError("IMU_PRIVACY_INVALID", "imu_privacy.zeroized must be boolean true.")
    return {
        "ring_buffer_ms": ring_ms,
        "zeroized": True,
    }


def _validate_correlations(val: object) -> tuple[dict[str, object], str]:
    if not isinstance(val, dict) or len(val) != len(REQUIRED_CORRELATION_KEYS):
        raise IssueError(
            "CORRELATION_INVALID",
            "correlations must contain all 6 required Track B channels.",
        )
    if set(val.keys()) != set(REQUIRED_CORRELATION_KEYS):
        raise IssueError(
            "CORRELATION_INVALID",
            "correlations contains unexpected or missing channel keys.",
        )

    pass_count = 0
    fail_count = 0
    abstain_count = 0
    not_scorable_count = 0
    cleaned: dict[str, object] = {}

    for channel in REQUIRED_CORRELATION_KEYS:
        entry = val.get(channel)
        if not isinstance(entry, dict):
            raise IssueError("CORRELATION_INVALID", f"Channel {channel!r} must be an object.")
        if not set(entry.keys()).issubset(ALLOWED_CORR_FIELDS):
            raise IssueError("CORRELATION_INVALID", f"Channel {channel!r} has unknown fields.")

        status = entry.get("status")
        if not isinstance(status, str) or status not in VALID_STATUSES:
            raise IssueError("CORRELATION_INVALID", f"Channel {channel!r} has invalid status.")

        bps = entry.get("confidence_bps")
        if not _is_strict_int(bps) or not (0 <= bps <= 10_000):
            raise IssueError("CORRELATION_INVALID", f"Channel {channel!r} confidence_bps out of 0..=10000.")

        samples = entry.get("sample_count")
        if not _is_strict_int(samples) or samples < 0:
            raise IssueError("CORRELATION_INVALID", f"Channel {channel!r} sample_count must be >= 0.")

        offset_us = entry.get("offset_us")
        if not _is_strict_int(offset_us):
            raise IssueError("CORRELATION_INVALID", f"Channel {channel!r} offset_us must be an integer.")

        clean_entry: dict[str, object] = {
            "confidence_bps": bps,
            "offset_us": offset_us,
            "sample_count": samples,
            "status": status,
        }
        if "reason" in entry:
            reason = entry["reason"]
            if not isinstance(reason, str):
                raise IssueError("CORRELATION_INVALID", f"Channel {channel!r} reason must be a string.")
            if len(reason.encode("utf-8")) > MAX_REASON_BYTES:
                raise IssueError(
                    "CORRELATION_INVALID",
                    f"Channel {channel!r} reason exceeds {MAX_REASON_BYTES} UTF-8 bytes.",
                )
            clean_entry["reason"] = reason
        else:
            reason = None

        if status == "PASS":
            pass_count += 1
        elif status == "FAIL":
            if not reason or not reason.strip():
                raise IssueError("CORRELATION_INVALID", f"Channel {channel!r} FAIL requires non-empty reason.")
            fail_count += 1
        elif status == "ABSTAIN_UNCERTAIN":
            if not reason or not reason.strip():
                raise IssueError(
                    "CORRELATION_INVALID",
                    f"Channel {channel!r} ABSTAIN_UNCERTAIN requires non-empty reason.",
                )
            abstain_count += 1
        else:  # NOT_SCORABLE
            if not reason or not reason.strip():
                raise IssueError(
                    "CORRELATION_INVALID",
                    f"Channel {channel!r} NOT_SCORABLE requires non-empty reason.",
                )
            not_scorable_count += 1

        cleaned[channel] = clean_entry

    if fail_count > 0:
        verdict = "FAIL"
    elif abstain_count > 0 or pass_count == 0:
        verdict = "ABSTAIN_UNCERTAIN"
    elif not_scorable_count > 0:
        verdict = "PARTIAL"
    else:
        verdict = "PASS"

    return cleaned, verdict


def validate_sidecar_template(
    obj: object,
    *,
    expected_parent_sha: str,
    expected_key_id: str,
) -> tuple[dict[str, object], dict[str, object], dict[str, object], str]:
    """Single source of truth for fail-closed qortrio.sidecar.v1 template validation."""
    _scan_forbidden_biometrics(obj)
    if not isinstance(obj, dict):
        raise IssueError("SIDECAR_SCHEMA_INVALID", "Sidecar JSON must be an object.")
    unexpected = set(obj.keys()) - ALLOWED_TOP_LEVEL_KEYS
    if unexpected:
        raise IssueError(
            "SIDECAR_SCHEMA_INVALID",
            f"Unexpected top-level sidecar keys: {sorted(unexpected)}",
        )
    if "schema" in obj and obj["schema"] != SIDECAR_SCHEMA_V1:
        raise IssueError(
            "SIDECAR_SCHEMA_INVALID",
            f"Sidecar schema must be {SIDECAR_SCHEMA_V1!r} when present.",
        )

    if "sig" in obj:
        sig_val = obj["sig"]
        if isinstance(sig_val, str) and sig_val.strip():
            raise IssueError(
                "SIDECAR_ALREADY_SIGNED",
                "Input sidecar already contains a signature; pass an unsigned template.",
            )
        raise IssueError(
            "SIDECAR_SCHEMA_INVALID",
            "Unsigned sidecar template must not carry an invalid or empty sig field.",
        )

    if "parent_receipt_jcs_sha256" in obj:
        tpl_parent = obj["parent_receipt_jcs_sha256"]
        if not isinstance(tpl_parent, str):
            raise IssueError(
                "SIDECAR_SCHEMA_INVALID",
                "parent_receipt_jcs_sha256 must be a string when present.",
            )
        if tpl_parent != expected_parent_sha:
            raise IssueError(
                "PARENT_HASH_MISMATCH",
                "Sidecar template parent_receipt_jcs_sha256 does not match --receipt digest.",
            )

    if "key_id" in obj:
        tpl_key_id = obj["key_id"]
        if not isinstance(tpl_key_id, str):
            raise IssueError(
                "SIDECAR_SCHEMA_INVALID",
                "key_id must be a string when present.",
            )
        if tpl_key_id != expected_key_id:
            raise IssueError(
                "INTERFACE_ROLE_KEY_MISMATCH",
                "Sidecar template key_id does not match --key.",
            )

    clock_sync = _validate_clock_sync(obj.get("clock_sync"))
    imu_privacy = _validate_imu_privacy(obj.get("imu_privacy"))
    correlations, verdict = _validate_correlations(obj.get("correlations"))
    return clock_sync, imu_privacy, correlations, verdict


def compute_receipt_jcs_sha256(receipt_path: Path) -> str:
    """Validate receipt JSON as qor-receipt/v0 and return its RFC 8785 JCS SHA-256 hex digest."""
    if not receipt_path.is_file():
        raise IssueError("RECEIPT_MISSING", f"Receipt file not found: {receipt_path}")
    raw = receipt_path.read_bytes()
    receipt_obj = parse_strict_json_bytes(raw)
    if not isinstance(receipt_obj, dict) or receipt_obj.get("schema") != RECEIPT_SCHEMA_V0:
        raise IssueError(
            "RECEIPT_SCHEMA_INVALID",
            f"Receipt must be a valid {RECEIPT_SCHEMA_V0!r} JSON object.",
        )
    keys = set(receipt_obj.keys())
    if not REQUIRED_RECEIPT_TOP_KEYS.issubset(keys) or not keys.issubset(
        REQUIRED_RECEIPT_TOP_KEYS | OPTIONAL_RECEIPT_TOP_KEYS
    ):
        raise IssueError(
            "RECEIPT_SCHEMA_INVALID",
            "Receipt must contain all required qor-receipt/v0 top-level envelope keys.",
        )
    return sha256_hex(jcs_bytes(receipt_obj))


def _ensure_out_not_input(out_path: Path, inputs: list[tuple[str, Path]]) -> None:
    """Fail closed if --out resolves to or shares an inode with any input file."""
    out_resolved = out_path.resolve()
    out_exists = os.path.lexists(out_path)
    for label, inp_path in inputs:
        if out_resolved == inp_path.resolve():
            raise IssueError(
                "OUT_ALIASES_INPUT",
                f"--out must not point to --{label}: {out_path}",
            )
        if out_exists and os.path.lexists(inp_path):
            try:
                if os.path.samefile(out_path, inp_path):
                    raise IssueError(
                        "OUT_ALIASES_INPUT",
                        f"--out refers to the same file as --{label}: {out_path}",
                    )
            except OSError:
                pass


def cmd_sign(
    *,
    key_path_str: str,
    receipt_path_str: str,
    sidecar_path_str: str,
    out_path_str: str,
    as_json: bool,
) -> int:
    """Bind a qortrio.sidecar.v1 document to a qor-receipt/v0 digest and sign with Ed25519."""
    key_path = Path(key_path_str)
    receipt_path = Path(receipt_path_str)
    sidecar_path = Path(sidecar_path_str)
    out_path = Path(out_path_str)

    if out_path.exists() and not out_path.is_file():
        raise IssueError("OUT_NOT_FILE", f"Output path exists and is not a regular file: {out_path}")
    _ensure_out_not_input(
        out_path,
        [("key", key_path), ("receipt", receipt_path), ("sidecar", sidecar_path)],
    )

    priv = _load_private_key(key_path)
    timeout_sec = _resolve_lock_timeout_sec()

    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pubkey_hex = pub_raw.hex()
    key_id = f"ed25519:{pubkey_hex}"
    fingerprint = sha256_hex(pub_raw)

    parent_receipt_sha = compute_receipt_jcs_sha256(receipt_path)

    if not sidecar_path.is_file():
        raise IssueError("SIDECAR_MISSING", f"Sidecar file not found: {sidecar_path}")
    sidecar_raw = sidecar_path.read_bytes()
    sidecar_obj = parse_strict_json_bytes(sidecar_raw)
    clock_sync, imu_privacy, correlations, verdict = validate_sidecar_template(
        sidecar_obj,
        expected_parent_sha=parent_receipt_sha,
        expected_key_id=key_id,
    )

    unsigned: dict[str, object] = {
        "clock_sync": clock_sync,
        "correlations": correlations,
        "imu_privacy": imu_privacy,
        "key_id": key_id,
        "parent_receipt_jcs_sha256": parent_receipt_sha,
        "schema": SIDECAR_SCHEMA_V1,
    }
    msg = SIDECAR_SIGNING_DOMAIN + jcs_bytes(unsigned)
    sig_hex = priv.sign(msg).hex()

    signed_obj = dict(unsigned)
    signed_obj["sig"] = sig_hex
    canon_signed = jcs_bytes(signed_obj)
    sidecar_jcs_sha256 = sha256_hex(canon_signed)

    with _acquire_log_lock(out_path, timeout_sec):
        _atomic_write_bytes(out_path, canon_signed + b"\n")

    payload = {
        "ok": True,
        "out_path": str(out_path),
        "schema": SIDECAR_SCHEMA_V1,
        "verdict": verdict,
        "pubkey_hex": pubkey_hex,
        "key_id": key_id,
        "key_fingerprint_sha256": fingerprint,
        "parent_receipt_jcs_sha256": parent_receipt_sha,
        "sidecar_jcs_sha256": sidecar_jcs_sha256,
    }
    if as_json:
        print(json.dumps(payload, separators=(",", ":")))
    else:
        print(f"Signed {SIDECAR_SCHEMA_V1} ({verdict}) -> {out_path}")
        print(f"Caller-pinned Ed25519 pubkey (64-hex): {pubkey_hex}")
        print(f"SHA-256 key fingerprint (raw key bytes): {fingerprint}")
        print(f"qor-receipt/v0 JCS SHA-256: {parent_receipt_sha}")
        print(f"Sidecar JCS SHA-256: {sidecar_jcs_sha256}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qorhub_issue_sidecar.py",
        description="Offline Stage 02 Track B Ed25519 keygen & qortrio.sidecar.v1 signing CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate an Ed25519 signing keypair (0600).")
    p_kg.add_argument("--out-key", required=True, help="Output path for private key (PEM PKCS8).")
    p_kg.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing private key file.",
    )
    p_kg.add_argument("--json", action="store_true", help="Emit compact JSON output.")

    p_sn = sub.add_parser(
        "sign",
        help="Bind qortrio.sidecar.v1 to a qor-receipt/v0 digest and sign with Ed25519.",
    )
    p_sn.add_argument("--key", required=True, help="Path to Ed25519 PEM private key.")
    p_sn.add_argument("--receipt", required=True, help="Path to read-only qor-receipt/v0 JSON.")
    p_sn.add_argument(
        "--sidecar",
        required=True,
        help="Path to unsigned or template qortrio.sidecar.v1 JSON.",
    )
    p_sn.add_argument("--out", required=True, help="Output path for signed sidecar JSON.")
    p_sn.add_argument("--json", action="store_true", help="Emit compact JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    as_json = bool(getattr(args, "json", False))
    try:
        if args.command == "keygen":
            return cmd_keygen(args.out_key, force=args.force, as_json=as_json)
        if args.command == "sign":
            return cmd_sign(
                key_path_str=args.key,
                receipt_path_str=args.receipt,
                sidecar_path_str=args.sidecar,
                out_path_str=args.out,
                as_json=as_json,
            )
        raise IssueError("INVALID_COMMAND", f"Unknown command: {args.command}")
    except IssueError as exc:
        if as_json:
            print(
                json.dumps(
                    {"ok": False, "error_code": exc.code, "detail": exc.message},
                    separators=(",", ":"),
                )
            )
        else:
            print(f"ERROR [{exc.code}]: {exc.message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
