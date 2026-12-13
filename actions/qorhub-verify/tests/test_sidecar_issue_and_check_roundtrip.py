"""Offline end-to-end tests for scripts/qorhub_issue_sidecar.py, LEAGUE-QUICKSTART.md, and scripts/qorhub_check.sh --mode sidecar."""

from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SIDECAR_CLI = REPO_ROOT / "scripts" / "qorhub_issue_sidecar.py"
CHECK_CLI = REPO_ROOT / "scripts" / "qorhub_check.sh"
LEAGUE_DOC = REPO_ROOT / "docs" / "pilot" / "stage02" / "LEAGUE-QUICKSTART.md"

EXPECTED_SYNTHETIC_RECEIPT_SHA = (
    "75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad"
)

BANNED_PATTERNS = [
    re.compile(r"\x61ttested", re.IGNORECASE),
    re.compile(r"\x61ttestation", re.IGNORECASE),
    re.compile(r"\x61nti-cheat", re.IGNORECASE),
    re.compile(r"proof-of-hum\x61n", re.IGNORECASE),
    re.compile(r"verified sk\x69ll", re.IGNORECASE),
    re.compile(r"\bprov\x65s\b", re.IGNORECASE),
    re.compile(r"\bprov\x65n\b", re.IGNORECASE),
    re.compile(r"\bL\x49VE\b"),
    re.compile(r"\bVER\x49FIED\b"),
    re.compile(r"\bg\x6fld\b", re.IGNORECASE),
]

BRAND_AVOID_PATTERNS = [
    re.compile(r"\bsony\b", re.IGNORECASE),
    re.compile(r"\bea\b", re.IGNORECASE),
    re.compile(r"\bactivision\b", re.IGNORECASE),
    re.compile(r"\bmadden\b", re.IGNORECASE),
    re.compile(r"\bcod\b", re.IGNORECASE),
]


def assert_no_banned_wording(testcase: unittest.TestCase, text: str, label: str) -> None:
    for pat in BANNED_PATTERNS:
        testcase.assertIsNone(
            pat.search(text),
            f"Banned wording matched {pat.pattern!r} in {label}:\n{text}",
        )


def make_synthetic_receipt_text() -> str:
    # Matches the exact signed_envelope qor-receipt/v0 fixture in Rust tests without literal banned wording.
    return (
        '{"agreement":{"mismatches":[],"timelines_agree":null},'
        '"challenges":[],"checkpoints":{},'
        '"match":{"ended_ms":2,"game":"demo","match_id":"m1","mode":"single","platform":"pc","scorebug_profile":"test","started_ms":1},'
        '"players":[{"key_kind":"software","player_id":"p","pubkey":"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c","role":"home"}],'
        '"referee":{"key_id":"6a3803d5f059902a","key_kind":"local","pubkey":"8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"},'
        '"result":{"away_score":0,"final_t_ms":2,"home_score":1,"method":"end_menu_read","quarter":1,"winner":"home"},'
        '"schema":"qor-receipt/v0","signals":{},'
        '"signatures":{"players":{"home":{"key_id":"34750f98bd59fcfc","sig":"215bb1698960257d090964c49350a50ff17c38122482ad0986dbedbe8f874509f704fbf46936a21ab52668664cc7bfd6576bad4c5127674028c85d599b474505"}},'
        '"referee":{"key_id":"6a3803d5f059902a","sig":"5454eec52ec3b8a8e554e6a268ebe6df394aa2405fe17c2558cd00d61752ba1a5cb34e34cab30d2508c2be08a38238792226f9a7555f24492ee3bd628e319008"}},'
        '"trust_tier":"single-\\u0061ttested"}'
    )


def make_sidecar_template(*, hud_status: str = "ABSTAIN_UNCERTAIN") -> dict[str, object]:
    hud: dict[str, object] = {
        "confidence_bps": 2000 if hud_status != "PASS" else 9100,
        "offset_us": 0,
        "sample_count": 1 if hud_status != "PASS" else 8,
        "status": hud_status,
    }
    if hud_status != "PASS":
        hud["reason"] = "Score obscured"
    return {
        "clock_sync": {
            "drift_ppm": 0,
            "hid_transport": "usb_0x01",
            "warmup_frames_dropped": 10,
        },
        "imu_privacy": {
            "ring_buffer_ms": 500,
            "zeroized": True,
        },
        "correlations": {
            "hid_inputs": {"confidence_bps": 9100, "offset_us": 0, "sample_count": 8, "status": "PASS"},
            "imu_volatile": {"confidence_bps": 9100, "offset_us": 0, "sample_count": 8, "status": "PASS"},
            "hdmi_audio_onset": {"confidence_bps": 9100, "offset_us": 0, "sample_count": 8, "status": "PASS"},
            "haptics_rumble": {"confidence_bps": 9100, "offset_us": 0, "sample_count": 8, "status": "PASS"},
            "optical_flow": {"confidence_bps": 9100, "offset_us": 0, "sample_count": 8, "status": "PASS"},
            "hud_events": hud,
        },
    }


class TestSidecarIssueAndCheckRoundTrip(unittest.TestCase):
    def _run_cli(self, args: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(SIDECAR_CLI), *args],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def _run_check(self, args: list[str], summary_path: Path) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env["GITHUB_STEP_SUMMARY"] = str(summary_path)
        return subprocess.run(
            ["bash", str(CHECK_CLI), *args],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_keygen_and_sign_roundtrip_abstain_and_pass_with_qorhub_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_path = tmp_dir / "league.key"
            receipt_path = tmp_dir / "match-receipt.json"
            tmpl_abstain_path = tmp_dir / "sidecar-abstain-tmpl.json"
            signed_abstain_path = tmp_dir / "sidecar-abstain-signed.json"
            tmpl_pass_path = tmp_dir / "sidecar-pass-tmpl.json"
            signed_pass_path = tmp_dir / "sidecar-pass-signed.json"

            receipt_text = make_synthetic_receipt_text()
            receipt_path.write_text(receipt_text, encoding="utf-8")
            receipt_orig_bytes = receipt_path.read_bytes()

            kg = self._run_cli(["keygen", "--out-key", str(key_path), "--json"])
            self.assertEqual(kg.returncode, 0, kg.stderr + kg.stdout)
            kg_data = json.loads(kg.stdout)
            self.assertTrue(kg_data["ok"])
            pubkey_hex = kg_data["pubkey_hex"]
            fingerprint = kg_data["key_fingerprint_sha256"]
            self.assertEqual(fingerprint, hashlib.sha256(bytes.fromhex(pubkey_hex)).hexdigest())
            self.assertNotIn("PRIVATE KEY", kg.stdout + kg.stderr)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)

            # 1. Sign ABSTAIN_UNCERTAIN sidecar and verify with scripts/qorhub_check.sh --mode sidecar
            tmpl_abstain_path.write_text(json.dumps(make_sidecar_template(hud_status="ABSTAIN_UNCERTAIN")), encoding="utf-8")
            sn_ab = self._run_cli(
                [
                    "sign",
                    "--key",
                    str(key_path),
                    "--receipt",
                    str(receipt_path),
                    "--sidecar",
                    str(tmpl_abstain_path),
                    "--out",
                    str(signed_abstain_path),
                    "--json",
                ]
            )
            self.assertEqual(sn_ab.returncode, 0, sn_ab.stderr + sn_ab.stdout)
            sn_data = json.loads(sn_ab.stdout)
            self.assertTrue(sn_data["ok"])
            self.assertEqual(sn_data["verdict"], "ABSTAIN_UNCERTAIN")
            self.assertEqual(sn_data["parent_receipt_jcs_sha256"], EXPECTED_SYNTHETIC_RECEIPT_SHA)
            self.assertEqual(receipt_path.read_bytes(), receipt_orig_bytes)

            summary_ab = tmp_dir / "summary-abstain.md"
            chk_ab = self._run_check(
                [
                    "--mode",
                    "sidecar",
                    "--artifact",
                    str(signed_abstain_path),
                    "--pubkey",
                    pubkey_hex,
                    "--expected-receipt-sha256",
                    EXPECTED_SYNTHETIC_RECEIPT_SHA,
                    "--json",
                ],
                summary_ab,
            )
            self.assertEqual(chk_ab.returncode, 0, chk_ab.stderr + chk_ab.stdout)
            chk_ab_data = json.loads(chk_ab.stdout)
            self.assertTrue(chk_ab_data["ok"])
            self.assertEqual(chk_ab_data["result"], "ABSTAIN_UNCERTAIN")
            self.assertNotEqual(chk_ab_data["result"], "PASS")
            self.assertEqual(chk_ab_data["key_fingerprint_sha256"], fingerprint)

            ab_summary_txt = summary_ab.read_text(encoding="utf-8")
            self.assertIn("`ABSTAIN_UNCERTAIN`", ab_summary_txt)
            self.assertIn("NOT", ab_summary_txt)
            self.assertIn("Explicit scope boundary", ab_summary_txt)
            assert_no_banned_wording(self, ab_summary_txt, "sidecar ABSTAIN summary")

            # 2. Sign PASS sidecar and verify with scripts/qorhub_check.sh --mode sidecar
            tmpl_pass_path.write_text(json.dumps(make_sidecar_template(hud_status="PASS")), encoding="utf-8")
            sn_pass = self._run_cli(
                [
                    "sign",
                    "--key",
                    str(key_path),
                    "--receipt",
                    str(receipt_path),
                    "--sidecar",
                    str(tmpl_pass_path),
                    "--out",
                    str(signed_pass_path),
                    "--json",
                ]
            )
            self.assertEqual(sn_pass.returncode, 0, sn_pass.stderr + sn_pass.stdout)
            self.assertEqual(json.loads(sn_pass.stdout)["verdict"], "PASS")

            summary_pass = tmp_dir / "summary-pass.md"
            chk_pass = self._run_check(
                [
                    "--mode",
                    "sidecar",
                    "--artifact",
                    str(signed_pass_path),
                    "--pubkey",
                    pubkey_hex,
                    "--expected-receipt-sha256",
                    EXPECTED_SYNTHETIC_RECEIPT_SHA,
                    "--json",
                ],
                summary_pass,
            )
            self.assertEqual(chk_pass.returncode, 0, chk_pass.stderr + chk_pass.stdout)
            chk_pass_data = json.loads(chk_pass.stdout)
            self.assertEqual(chk_pass_data["result"], "PASS")
            pass_summary_txt = summary_pass.read_text(encoding="utf-8")
            self.assertIn("does not imply operational or controller certainty", pass_summary_txt)
            assert_no_banned_wording(self, pass_summary_txt, "sidecar PASS summary")

            # 3. 1-byte tamper in signed sidecar -> FAIL CLOSED (BAD_SIGNATURE)
            signed_bytes = signed_abstain_path.read_bytes()
            self.assertNotIn(b"\r", signed_bytes)
            tampered_bytes = signed_bytes.replace(b"Score obscured", b"Score tampered", 1)
            self.assertNotEqual(tampered_bytes, signed_bytes)
            tampered_path = tmp_dir / "sidecar-tampered.json"
            tampered_path.write_bytes(tampered_bytes)

            chk_tamp = self._run_check(
                [
                    "--mode",
                    "sidecar",
                    "--artifact",
                    str(tampered_path),
                    "--pubkey",
                    pubkey_hex,
                    "--expected-receipt-sha256",
                    EXPECTED_SYNTHETIC_RECEIPT_SHA,
                    "--json",
                ],
                tmp_dir / "summary-tamp.md",
            )
            self.assertEqual(chk_tamp.returncode, 1)
            tamp_data = json.loads(chk_tamp.stdout)
            self.assertFalse(tamp_data["ok"])
            self.assertEqual(tamp_data["result"], "FAIL CLOSED")
            self.assertEqual(tamp_data["error_code"], "BAD_SIGNATURE")

            # 4. Mismatched expected_receipt_sha256 -> FAIL CLOSED (PARENT_HASH_MISMATCH)
            chk_bad_rec = self._run_check(
                [
                    "--mode",
                    "sidecar",
                    "--artifact",
                    str(signed_abstain_path),
                    "--pubkey",
                    pubkey_hex,
                    "--expected-receipt-sha256",
                    "11" * 32,
                    "--json",
                ],
                tmp_dir / "summary-bad-rec.md",
            )
            self.assertEqual(chk_bad_rec.returncode, 1)
            bad_rec_data = json.loads(chk_bad_rec.stdout)
            self.assertEqual(bad_rec_data["result"], "FAIL CLOSED")
            self.assertEqual(bad_rec_data["error_code"], "PARENT_HASH_MISMATCH")

            # 5. Wrong pinned pubkey -> FAIL CLOSED (INTERFACE_ROLE_KEY_MISMATCH)
            chk_wrong_pub = self._run_check(
                [
                    "--mode",
                    "sidecar",
                    "--artifact",
                    str(signed_abstain_path),
                    "--pubkey",
                    "22" * 32,
                    "--expected-receipt-sha256",
                    EXPECTED_SYNTHETIC_RECEIPT_SHA,
                    "--json",
                ],
                tmp_dir / "summary-wrong-pub.md",
            )
            self.assertEqual(chk_wrong_pub.returncode, 1)
            wrong_pub_data = json.loads(chk_wrong_pub.stdout)
            self.assertEqual(wrong_pub_data["result"], "FAIL CLOSED")
            self.assertEqual(wrong_pub_data["error_code"], "INTERFACE_ROLE_KEY_MISMATCH")

            # 6. NIT-1: PARTIAL (NOT_SCORABLE -> rc=0, PARTIAL) and FAIL (SIDECAR_CORRELATION_FAIL -> rc=1)
            tmpl_partial = make_sidecar_template(hud_status="NOT_SCORABLE")
            tmpl_partial["correlations"]["hud_events"]["reason"] = "HUD occluded"  # type: ignore[index]
            partial_tmpl_path = tmp_dir / "sidecar-partial-tmpl.json"
            partial_signed_path = tmp_dir / "sidecar-partial-signed.json"
            partial_tmpl_path.write_text(json.dumps(tmpl_partial), encoding="utf-8")
            self.assertEqual(
                self._run_cli(
                    [
                        "sign",
                        "--key",
                        str(key_path),
                        "--receipt",
                        str(receipt_path),
                        "--sidecar",
                        str(partial_tmpl_path),
                        "--out",
                        str(partial_signed_path),
                    ]
                ).returncode,
                0,
            )
            chk_partial = self._run_check(
                [
                    "--mode",
                    "sidecar",
                    "--artifact",
                    str(partial_signed_path),
                    "--pubkey",
                    pubkey_hex,
                    "--expected-receipt-sha256",
                    EXPECTED_SYNTHETIC_RECEIPT_SHA,
                    "--json",
                ],
                tmp_dir / "summary-partial.md",
            )
            self.assertEqual(chk_partial.returncode, 0, chk_partial.stderr + chk_partial.stdout)
            self.assertEqual(json.loads(chk_partial.stdout)["result"], "PARTIAL")

            tmpl_fail = make_sidecar_template(hud_status="FAIL")
            tmpl_fail["correlations"]["hud_events"]["reason"] = "Mismatch observed"  # type: ignore[index]
            fail_tmpl_path = tmp_dir / "sidecar-fail-tmpl.json"
            fail_signed_path = tmp_dir / "sidecar-fail-signed.json"
            fail_tmpl_path.write_text(json.dumps(tmpl_fail), encoding="utf-8")
            self.assertEqual(
                self._run_cli(
                    [
                        "sign",
                        "--key",
                        str(key_path),
                        "--receipt",
                        str(receipt_path),
                        "--sidecar",
                        str(fail_tmpl_path),
                        "--out",
                        str(fail_signed_path),
                    ]
                ).returncode,
                0,
            )
            chk_fail = self._run_check(
                [
                    "--mode",
                    "sidecar",
                    "--artifact",
                    str(fail_signed_path),
                    "--pubkey",
                    pubkey_hex,
                    "--expected-receipt-sha256",
                    EXPECTED_SYNTHETIC_RECEIPT_SHA,
                    "--json",
                ],
                tmp_dir / "summary-fail.md",
            )
            self.assertEqual(chk_fail.returncode, 1)
            fail_data = json.loads(chk_fail.stdout)
            self.assertEqual(fail_data["result"], "FAIL CLOSED")
            self.assertEqual(fail_data["error_code"], "SIDECAR_CORRELATION_FAIL")

    def test_sign_fail_closed_on_bad_inputs_biometrics_and_held_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_path = tmp_dir / "league.key"
            receipt_path = tmp_dir / "receipt.json"
            bad_receipt_path = tmp_dir / "bad-receipt.json"
            sidecar_path = tmp_dir / "sidecar.json"
            out_path = tmp_dir / "signed.json"

            self.assertEqual(self._run_cli(["keygen", "--out-key", str(key_path)]).returncode, 0)
            receipt_path.write_text(make_synthetic_receipt_text(), encoding="utf-8")
            bad_receipt_path.write_text('{"schema":"other/v1"}', encoding="utf-8")

            bad_key = tmp_dir / "bad.key"
            bad_key.write_text("not a pem key\n", encoding="utf-8")

            # Missing/corrupt files & wrong receipt schema
            for k, r, s, code in [
                (tmp_dir / "missing.key", receipt_path, sidecar_path, "KEY_MISSING"),
                (bad_key, receipt_path, sidecar_path, "KEY_CORRUPT"),
                (key_path, tmp_dir / "missing-receipt.json", sidecar_path, "RECEIPT_MISSING"),
                (key_path, bad_receipt_path, sidecar_path, "RECEIPT_SCHEMA_INVALID"),
                (key_path, receipt_path, tmp_dir / "missing-sidecar.json", "SIDECAR_MISSING"),
            ]:
                sidecar_path.write_text(json.dumps(make_sidecar_template()), encoding="utf-8")
                res = self._run_cli(
                    ["sign", "--key", str(k), "--receipt", str(r), "--sidecar", str(s), "--out", str(out_path), "--json"]
                )
                self.assertEqual(res.returncode, 1, f"code={code} out={res.stdout} err={res.stderr}")
                self.assertEqual(json.loads(res.stdout)["error_code"], code)
                self.assertFalse(out_path.exists())

            # Schema/privacy/biometric fail-closed cases
            base = make_sidecar_template()

            bio = copy.deepcopy(base)
            bio["correlations"]["imu_volatile"]["raw_imu_samples"] = [1, 2, 3]  # type: ignore[index]
            no_zero = copy.deepcopy(base)
            no_zero["imu_privacy"]["zeroized"] = False  # type: ignore[index]
            low_warm = copy.deepcopy(base)
            low_warm["clock_sync"]["warmup_frames_dropped"] = 5  # type: ignore[index]
            missing_ch = copy.deepcopy(base)
            del missing_ch["correlations"]["hud_events"]  # type: ignore[attr-defined]
            empty_reason = copy.deepcopy(base)
            empty_reason["correlations"]["hud_events"]["reason"] = "   "  # type: ignore[index]

            for bad_obj, expected_code in [
                (bio, "RAW_BIOMETRIC_FORBIDDEN"),
                (no_zero, "IMU_PRIVACY_INVALID"),
                (low_warm, "CLOCK_SYNC_INVALID"),
                (missing_ch, "CORRELATION_INVALID"),
                (empty_reason, "CORRELATION_INVALID"),
            ]:
                sidecar_path.write_text(json.dumps(bad_obj), encoding="utf-8")
                res = self._run_cli(
                    [
                        "sign",
                        "--key",
                        str(key_path),
                        "--receipt",
                        str(receipt_path),
                        "--sidecar",
                        str(sidecar_path),
                        "--out",
                        str(out_path),
                        "--json",
                    ]
                )
                self.assertEqual(res.returncode, 1, f"expected={expected_code} out={res.stdout}")
                self.assertEqual(json.loads(res.stdout)["error_code"], expected_code)
                self.assertFalse(out_path.exists())

            # Held lockfile -> LOG_LOCK_TIMEOUT without overwriting out_path
            sidecar_path.write_text(json.dumps(base), encoding="utf-8")
            lock_path = out_path.with_name(f".{out_path.name}.lock")
            lock_path.write_text("99999\n", encoding="utf-8")
            res_lock = self._run_cli(
                [
                    "sign",
                    "--key",
                    str(key_path),
                    "--receipt",
                    str(receipt_path),
                    "--sidecar",
                    str(sidecar_path),
                    "--out",
                    str(out_path),
                    "--json",
                ],
                extra_env={"QORHUB_LOCK_TIMEOUT_SEC": "0.1"},
            )
            self.assertEqual(res_lock.returncode, 1)
            self.assertEqual(json.loads(res_lock.stdout)["error_code"], "LOG_LOCK_TIMEOUT")
            self.assertFalse(out_path.exists())
            self.assertTrue(lock_path.exists())
            lock_path.unlink()

            # BLOCK-1: --out aliasing --key, --receipt, or --sidecar fails closed and preserves bytes
            sidecar_path.write_text(json.dumps(base), encoding="utf-8")
            key_orig = key_path.read_bytes()
            rec_orig = receipt_path.read_bytes()
            sc_orig = sidecar_path.read_bytes()
            for alias_target in [key_path, receipt_path, sidecar_path]:
                res_alias = self._run_cli(
                    [
                        "sign",
                        "--key",
                        str(key_path),
                        "--receipt",
                        str(receipt_path),
                        "--sidecar",
                        str(sidecar_path),
                        "--out",
                        str(alias_target),
                        "--json",
                    ]
                )
                self.assertEqual(res_alias.returncode, 1)
                self.assertEqual(json.loads(res_alias.stdout)["error_code"], "OUT_ALIASES_INPUT")
                self.assertEqual(key_path.read_bytes(), key_orig)
                self.assertEqual(receipt_path.read_bytes(), rec_orig)
                self.assertEqual(sidecar_path.read_bytes(), sc_orig)

            # BLOCK-3: pre-existing sig, mismatched parent/key_id, and garbage types fail closed
            signed_pre = copy.deepcopy(base)
            signed_pre["sig"] = "ab" * 64  # type: ignore[index]
            bad_sig_type = copy.deepcopy(base)
            bad_sig_type["sig"] = 12345  # type: ignore[index]
            bad_parent_type = copy.deepcopy(base)
            bad_parent_type["parent_receipt_jcs_sha256"] = False  # type: ignore[index]
            wrong_parent = copy.deepcopy(base)
            wrong_parent["parent_receipt_jcs_sha256"] = "aa" * 32  # type: ignore[index]
            bad_kid_type = copy.deepcopy(base)
            bad_kid_type["key_id"] = ["garbage"]  # type: ignore[index]
            wrong_kid = copy.deepcopy(base)
            wrong_kid["key_id"] = "ed25519:" + ("cc" * 32)  # type: ignore[index]

            # SHOULD-2: >65536 byte reason rejected before signing
            huge_reason = copy.deepcopy(base)
            huge_reason["correlations"]["hud_events"]["reason"] = "x" * 70_000  # type: ignore[index]

            # NIT-1: bool vs int rejections
            bool_ring = copy.deepcopy(base)
            bool_ring["imu_privacy"]["ring_buffer_ms"] = True  # type: ignore[index]
            bool_warm = copy.deepcopy(base)
            bool_warm["clock_sync"]["warmup_frames_dropped"] = True  # type: ignore[index]

            for bad_tpl, code in [
                (signed_pre, "SIDECAR_ALREADY_SIGNED"),
                (bad_sig_type, "SIDECAR_SCHEMA_INVALID"),
                (bad_parent_type, "SIDECAR_SCHEMA_INVALID"),
                (wrong_parent, "PARENT_HASH_MISMATCH"),
                (bad_kid_type, "SIDECAR_SCHEMA_INVALID"),
                (wrong_kid, "INTERFACE_ROLE_KEY_MISMATCH"),
                (huge_reason, "CORRELATION_INVALID"),
                (bool_ring, "IMU_PRIVACY_INVALID"),
                (bool_warm, "CLOCK_SYNC_INVALID"),
            ]:
                sidecar_path.write_text(json.dumps(bad_tpl), encoding="utf-8")
                res_bad = self._run_cli(
                    [
                        "sign",
                        "--key",
                        str(key_path),
                        "--receipt",
                        str(receipt_path),
                        "--sidecar",
                        str(sidecar_path),
                        "--out",
                        str(out_path),
                        "--json",
                    ]
                )
                self.assertEqual(res_bad.returncode, 1, f"code={code} out={res_bad.stdout}")
                self.assertEqual(json.loads(res_bad.stdout)["error_code"], code)
                self.assertFalse(out_path.exists())

            # SHOULD-3: stub {"schema":"qor-receipt/v0"} fails closed with RECEIPT_SCHEMA_INVALID
            stub_receipt = tmp_dir / "stub-receipt.json"
            stub_receipt.write_text('{"schema":"qor-receipt/v0"}', encoding="utf-8")
            sidecar_path.write_text(json.dumps(base), encoding="utf-8")
            res_stub = self._run_cli(
                [
                    "sign",
                    "--key",
                    str(key_path),
                    "--receipt",
                    str(stub_receipt),
                    "--sidecar",
                    str(sidecar_path),
                    "--out",
                    str(out_path),
                    "--json",
                ]
            )
            self.assertEqual(res_stub.returncode, 1)
            self.assertEqual(json.loads(res_stub.stdout)["error_code"], "RECEIPT_SCHEMA_INVALID")

            # Template with matching parent_receipt_jcs_sha256 and key_id (without sig) signs cleanly
            dup_kg_pub = json.loads(
                self._run_cli(["keygen", "--out-key", str(tmp_dir / "matching.key"), "--json"]).stdout
            )
            matching_tpl = copy.deepcopy(base)
            matching_tpl["schema"] = "qortrio.sidecar.v1"
            matching_tpl["parent_receipt_jcs_sha256"] = EXPECTED_SYNTHETIC_RECEIPT_SHA
            matching_tpl["key_id"] = dup_kg_pub["key_id"]
            sidecar_path.write_text(json.dumps(matching_tpl), encoding="utf-8")
            matching_out = tmp_dir / "matching-signed.json"
            res_match = self._run_cli(
                [
                    "sign",
                    "--key",
                    str(tmp_dir / "matching.key"),
                    "--receipt",
                    str(receipt_path),
                    "--sidecar",
                    str(sidecar_path),
                    "--out",
                    str(matching_out),
                    "--json",
                ]
            )
            self.assertEqual(res_match.returncode, 0, res_match.stderr + res_match.stdout)
            self.assertEqual(json.loads(res_match.stdout)["verdict"], "ABSTAIN_UNCERTAIN")

            # NIT-1: keygen overwrite refusal (KEY_EXISTS) + gitignore warning
            dup_kg = self._run_cli(["keygen", "--out-key", str(key_path), "--json"])
            self.assertEqual(dup_kg.returncode, 1)
            self.assertEqual(json.loads(dup_kg.stdout)["error_code"], "KEY_EXISTS")
            self.assertEqual(key_path.read_bytes(), key_orig)

            git_repo = tmp_dir / "league-git"
            git_repo.mkdir()
            subprocess.check_call(["git", "-C", str(git_repo), "init", "--quiet"])
            warn_kg = self._run_cli(["keygen", "--out-key", str(git_repo / "signer.key"), "--json"])
            self.assertEqual(warn_kg.returncode, 0)
            self.assertTrue(json.loads(warn_kg.stdout)["gitignore_warning"])
            self.assertIn("NOT gitignored", warn_kg.stderr)

    def test_concurrent_sign_writes_valid_sidecar_with_no_leftover_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_path = tmp_dir / "league.key"
            receipt_path = tmp_dir / "receipt.json"
            tmpl_path = tmp_dir / "sidecar.json"
            out_path = tmp_dir / "signed.json"

            kg = self._run_cli(["keygen", "--out-key", str(key_path), "--json"])
            self.assertEqual(kg.returncode, 0)
            pubkey_hex = json.loads(kg.stdout)["pubkey_hex"]

            receipt_path.write_text(make_synthetic_receipt_text(), encoding="utf-8")
            tmpl_path.write_text(json.dumps(make_sidecar_template()), encoding="utf-8")

            procs = [
                subprocess.Popen(
                    [
                        sys.executable,
                        str(SIDECAR_CLI),
                        "sign",
                        "--key",
                        str(key_path),
                        "--receipt",
                        str(receipt_path),
                        "--sidecar",
                        str(tmpl_path),
                        "--out",
                        str(out_path),
                        "--json",
                    ],
                    cwd=str(REPO_ROOT),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                )
                for _ in range(4)
            ]
            for idx, proc in enumerate(procs, start=1):
                out, err = proc.communicate(timeout=30)
                self.assertEqual(proc.returncode, 0, f"worker {idx} failed: out={out} err={err}")

            lock_path = out_path.with_name(f".{out_path.name}.lock")
            self.assertFalse(lock_path.exists())

            chk = self._run_check(
                [
                    "--mode",
                    "sidecar",
                    "--artifact",
                    str(out_path),
                    "--pubkey",
                    pubkey_hex,
                    "--expected-receipt-sha256",
                    EXPECTED_SYNTHETIC_RECEIPT_SHA,
                    "--json",
                ],
                tmp_dir / "summary-conc.md",
            )
            self.assertEqual(chk.returncode, 0, chk.stderr + chk.stdout)
            self.assertEqual(json.loads(chk.stdout)["result"], "ABSTAIN_UNCERTAIN")

    def test_league_quickstart_hygiene_and_accuracy(self) -> None:
        self.assertTrue(LEAGUE_DOC.is_file(), f"Missing {LEAGUE_DOC}")
        doc = LEAGUE_DOC.read_text(encoding="utf-8")
        self.assertIn("git clone https://github.com/ConWan30/qorhub.git", doc)
        self.assertIn('qorhub_issue_sidecar.py" keygen', doc)
        self.assertIn('qorhub_issue_sidecar.py" sign', doc)
        self.assertIn('qorhub_check.sh"', doc)
        self.assertIn("--mode sidecar", doc)
        self.assertIn("https://conwan30.github.io/qorhub/check/", doc)
        self.assertIn("QorTrio Sidecar (v1)", doc)
        self.assertIn("Expected parent_receipt_jcs_sha256", doc)
        self.assertIn("Pinned Ed25519 public key", doc)
        self.assertIn("`key_id` (`ed25519:<64-hex>`)", doc)
        self.assertIn("non-gambling", doc.lower())
        self.assertIn("Scope boundary", doc)
        self.assertNotIn("actions/qorhub-verify@main", doc)
        assert_no_banned_wording(self, doc, "docs/pilot/stage02/LEAGUE-QUICKSTART.md")
        for pat in BRAND_AVOID_PATTERNS:
            self.assertIsNone(pat.search(doc), f"Avoided brand term {pat.pattern!r} in {LEAGUE_DOC}")


if __name__ == "__main__":
    unittest.main()
