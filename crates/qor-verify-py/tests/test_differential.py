"""Offline differential tests for qorhub_verify_rs against the Python verifier."""

from __future__ import annotations

import atexit
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "ideas" / "agent-hub-contract"))
sys.path.insert(0, str(ROOT / "ideas" / "agent-hub-checker"))

from qorhub_contract import (  # noqa: E402
    INTERFACE_CONTRACT_PIN_INVALID,
    jcs_bytes,
    parse_strict_json_bytes,
    sha256_hex,
)
from qorhub_contract.strict_jcs import StrictJcsError  # noqa: E402
from qorhub_contract.vectors import _evaluate_vector  # noqa: E402
from qorhub_replay import check_log_bytes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402


def _load_extension():
    target_root = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target_root.is_absolute():
        target_root = ROOT / target_root
    names = ("libqorhub_verify_rs.so", "qorhub_verify_rs.dll", "libqorhub_verify_rs.dylib")
    candidates = [target_root / profile / name for profile in ("debug", "release") for name in names]
    built = next((path for path in candidates if path.exists()), None)
    if built is None:
        raise RuntimeError("build first with: cargo build --locked -p qor-verify-py")
    tmp = tempfile.TemporaryDirectory()
    atexit.register(tmp.cleanup)
    suffix = importlib.machinery.EXTENSION_SUFFIXES[0]
    dest = Path(tmp.name) / ("qorhub_verify_rs" + suffix)
    shutil.copyfile(built, dest)
    spec = importlib.util.spec_from_file_location("qorhub_verify_rs", dest)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load qorhub_verify_rs extension")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, tmp


rs, _ext_tmp = _load_extension()


class DifferentialTests(unittest.TestCase):
    maxDiff = None

    def test_canonicalize_success_matches_python_jcs(self) -> None:
        raw = '{ "z": [null, true, -2], "a": "x\\n" }'
        py = jcs_bytes(parse_strict_json_bytes(raw.encode())).decode()
        out = rs.canonicalize_jcs(raw)
        self.assertEqual(out, {"canonical": py, "ok": True})
        self.assertEqual(sha256_hex(out["canonical"].encode()), sha256_hex(py.encode()))

    def test_canonicalize_negative_codes_match_python(self) -> None:
        cases = [
            b'{"a":1,"a":2}',
            b'{"a":1.5}',
            b"\xef\xbb\xbf{}",
            b'{"a":-0}',
        ]
        for raw in cases:
            with self.assertRaises(StrictJcsError) as caught:
                parse_strict_json_bytes(raw)
            out = rs.canonicalize_jcs(raw.decode("utf-8"))
            self.assertEqual(out, {"code": caught.exception.code, "ok": False})

    def test_conformance_vectors_match_python_pin_and_counts(self) -> None:
        base = ROOT / "ideas" / "agent-hub-contract" / "vectors"
        text = (base / "conformance.v0.json").read_text(encoding="utf-8")
        pin = (base / "conformance.v0.sha256").read_text().strip()
        out = rs.run_conformance_vectors(text)
        self.assertEqual(
            out,
            {"digest": pin, "failed": 0, "ok": True, "passed": 34, "total": 34},
        )

    def test_negative_now_pin_row_matches_python_evaluator(self) -> None:
        path = ROOT / "ideas" / "agent-hub-contract" / "vectors" / "conformance.v0.json"
        doc = parse_strict_json_bytes(path.read_bytes())
        row = {
            "id": "nit-r1-negative-now",
            "kind": "pin_expiry_check",
            "valid_until_ms": 5,
            "now_ms": -1,
            "expected": {
                "status": "REFUSE",
                "code": INTERFACE_CONTRACT_PIN_INVALID,
                "output_sha256": None,
                "verdict": None,
            },
        }
        doc["vectors"].append(row)
        out = rs.run_conformance_vectors(jcs_bytes(doc).decode())
        self.assertTrue(out["ok"])
        self.assertEqual((out["passed"], out["total"], out["failed"]), (35, 35, 0))
        self.assertEqual(_evaluate_vector(row)["code"], INTERFACE_CONTRACT_PIN_INVALID)

    def _fixture_and_pin(self) -> tuple[bytes, str]:
        path = ROOT / "ideas" / "agent-hub-checker" / "tests" / "fixtures" / "v06" / "happy-v06.jsonl"
        raw = path.read_bytes()
        first = parse_strict_json_bytes(raw.splitlines()[0])
        return raw, sha256_hex(jcs_bytes(first))

    def _python_checker_reject(self, raw: bytes, pin: str) -> bool:
        report, rc = check_log_bytes(
            raw,
            trust_root_pin=pin,
            mode="v0.6-canonical",
            optional_checks="none",
        )
        return rc == 20 and report.get("verdict") == "REJECT"

    def test_happy_chain_not_rejected_and_hashes_match_kernel_scope(self) -> None:
        raw, pin = self._fixture_and_pin()
        out = rs.verify_log_chain(raw.decode())
        self.assertFalse(self._python_checker_reject(raw, pin))
        self.assertTrue(out["ok"])
        self.assertEqual(out["entries"], 4)
        self.assertEqual(len(out["hashes"]), 4)
        self.assertTrue(all(len(h) == 64 and h == h.lower() for h in out["hashes"]))

    def test_uppercase_signature_reject_parity(self) -> None:
        raw, pin = self._fixture_and_pin()
        lines = raw.decode().splitlines()
        pos = lines[-1].rfind('"sig":"') + 7
        lines[-1] = lines[-1][:pos] + lines[-1][pos : pos + 128].upper() + lines[-1][pos + 128 :]
        tampered = ("\n".join(lines) + "\n").encode()
        out = rs.verify_log_chain(tampered.decode())
        self.assertTrue(self._python_checker_reject(tampered, pin))
        self.assertEqual(out, {"code": "BAD_SIGNATURE", "ok": False})

    def test_duplicate_key_and_float_reject_parity(self) -> None:
        raw, pin = self._fixture_and_pin()
        cases = [
            raw.replace(b'"schema_version"', b'"schema_version","schema_version"', 1),
            raw.replace(b'"seq":0', b'"seq":0.0', 1),
        ]
        for tampered in cases:
            with self.subTest(tampered=tampered[:30]):
                out = rs.verify_log_chain(tampered.decode())
                self.assertTrue(self._python_checker_reject(tampered, pin))
                self.assertFalse(out["ok"])
                self.assertIsInstance(out["code"], str)


    def test_empty_and_flipped_vector_documents_fail_closed(self) -> None:
        path = ROOT / "ideas" / "agent-hub-contract" / "vectors" / "conformance.v0.json"
        doc = parse_strict_json_bytes(path.read_bytes())
        doc["vectors"][0]["expected"]["status"] = (
            "REFUSE" if doc["vectors"][0]["expected"]["status"] == "ACCEPT" else "ACCEPT"
        )
        flipped = rs.run_conformance_vectors(jcs_bytes(doc).decode())
        self.assertFalse(flipped["ok"])
        self.assertEqual(flipped["code"], "VECTORS_MISMATCH")
        self.assertEqual((flipped["passed"], flipped["failed"], flipped["total"]), (33, 1, 34))

        empty_doc = {"schema": "qorhub.vectors.v0", "vectors": []}
        empty = rs.run_conformance_vectors(jcs_bytes(empty_doc).decode())
        self.assertFalse(empty["ok"])
        self.assertEqual(empty["code"], "CONTRACT_SCHEMA_INVALID")
        self.assertEqual(empty["total"], 0)

    @staticmethod
    def _keypair(seed: int) -> tuple[Ed25519PrivateKey, str]:
        private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        return private, "ed25519:" + public

    @classmethod
    def _signed_entry(cls, seq: int, prev: str, private: Ed25519PrivateKey, key_id: str, entry_type: str, body: dict) -> dict:
        entry = {
            "schema_version": "qorhub.log.v0.6",
            "seq": seq,
            "prev_hash": prev,
            "role": "RUNNER",
            "key_id": key_id,
            "entry_type": entry_type,
            "body": body,
        }
        msg = b"qorhub.log.v0.6\x00" + jcs_bytes(entry)
        entry["sig"] = private.sign(msg).hex()
        return entry

    @classmethod
    def _synthetic_chain(cls, seed: int, roles: list[dict] | None) -> str:
        private, key_id = cls._keypair(seed)
        body = {"payload": 1}
        if roles is not None:
            body["roles"] = roles
        root = cls._signed_entry(0, "0" * 64, private, key_id, "trust_root", body)
        root_hash = sha256_hex(jcs_bytes(root))
        hop = cls._signed_entry(1, root_hash, private, key_id, "hop", {"payload": 2})
        return jcs_bytes(root).decode() + "\n" + jcs_bytes(hop).decode() + "\n"

    def _happy_pinned_json(self) -> str:
        raw, _ = self._fixture_and_pin()
        root = parse_strict_json_bytes(raw.splitlines()[0])
        return json.dumps(root["body"]["roles"], separators=(",", ":"))

    def test_pinned_entrypoint_passes_valid_fixture_and_rejects_attacker_key(self) -> None:
        pinned = self._happy_pinned_json()
        raw, _ = self._fixture_and_pin()
        good = rs.verify_log_chain_pinned(raw.decode(), pinned)
        self.assertTrue(good["ok"])
        self.assertEqual(good["entries"], 4)
        self.assertEqual(good["trust"], "caller-pinned")

        attacker = self._synthetic_chain(42, None)
        self.assertTrue(rs.verify_log_chain(attacker)["ok"])
        out = rs.verify_log_chain_pinned(attacker, pinned)
        self.assertEqual(out, {"code": "INTERFACE_ROLE_KEY_MISMATCH", "ok": False})

    def test_pinned_entrypoint_rejects_uppercase_short_or_non_hex_pin(self) -> None:
        # Closes QorProof PR #2 NOTE-1 (mutant P1): each bad pin sits beside valid rows.
        raw, _ = self._fixture_and_pin()
        rows = json.loads(self._happy_pinned_json())
        hex_part = rows[0]["key_id"].removeprefix("ed25519:")
        for bad in (
            "ed25519:" + hex_part.upper(),
            "ed25519:" + hex_part[:62],
            "ed25519:" + hex_part[:62] + "zz",
        ):
            pinned = json.dumps(rows + [{"role": "RUNNER", "key_id": bad}], separators=(",", ":"))
            with self.subTest(pin=bad):
                out = rs.verify_log_chain_pinned(raw.decode(), pinned)
                self.assertEqual(out, {"code": "BAD_KEY_ID", "ok": False})

    def test_invalid_or_mismatched_roles_table_fails_closed(self) -> None:
        _, attacker_key = self._keypair(42)
        invalid_roles = [{"role": "RUNNER", "key_id": attacker_key.upper()}]
        invalid = self._synthetic_chain(42, invalid_roles)
        self.assertEqual(rs.verify_log_chain(invalid), {"code": "SCHEMA_ERROR", "ok": False})

        _, other_key = self._keypair(43)
        mismatched_roles = [{"role": "RUNNER", "key_id": other_key}]
        mismatched = self._synthetic_chain(42, mismatched_roles)
        self.assertEqual(
            rs.verify_log_chain(mismatched),
            {"code": "INTERFACE_ROLE_KEY_MISMATCH", "ok": False},
        )

    def test_malformed_inputs_are_structured_not_exceptions(self) -> None:
        self.assertEqual(rs.canonicalize_jcs(""), {"code": "JSON_PARSE_ERROR", "ok": False})
        out = rs.run_conformance_vectors('{"schema":false}')
        self.assertFalse(out["ok"])
        self.assertIsInstance(out["code"], str)

    def test_verify_sidecar_v1_happy_and_negative_parity(self) -> None:
        private, key_id = self._keypair(77)
        pub_hex = key_id.removeprefix("ed25519:")
        parent_sha = "ab" * 32
        unsigned = {
            "schema": "qortrio.sidecar.v1",
            "parent_receipt_jcs_sha256": parent_sha,
            "clock_sync": {"warmup_frames_dropped": 12, "drift_ppm": 0, "hid_transport": "usb_0x01"},
            "imu_privacy": {"ring_buffer_ms": 1000, "zeroized": True},
            "correlations": {
                k: {"status": "PASS", "confidence_bps": 9000, "sample_count": 10, "offset_us": 0}
                for k in ("hid_inputs", "imu_volatile", "hdmi_audio_onset", "haptics_rumble", "optical_flow", "hud_events")
            },
            "key_id": key_id,
        }
        sig_hex = private.sign(b"qortrio.sidecar.v1\n" + jcs_bytes(unsigned)).hex()
        signed_doc = dict(unsigned, sig=sig_hex)
        signed_str = jcs_bytes(signed_doc).decode("utf-8")

        raw_ok = rs.verify_sidecar_v1(signed_str, parent_sha, pub_hex)
        parsed_ok = json.loads(raw_ok)
        self.assertTrue(parsed_ok["ok"])
        self.assertEqual(parsed_ok["verdict"], "PASS")
        self.assertEqual(parsed_ok["summary"]["pass_count"], 6)

        raw_bad_parent = rs.verify_sidecar_v1(signed_str, "cd" * 32, pub_hex)
        self.assertEqual(
            json.loads(raw_bad_parent),
            {"error_code": "PARENT_HASH_MISMATCH", "message": "PARENT_HASH_MISMATCH", "ok": False},
        )

        raw_bio = json.dumps(
            dict(unsigned, imu_privacy={"ring_buffer_ms": 1000, "zeroized": True, "raw_imu_samples": [1]}, sig=sig_hex)
        )
        self.assertEqual(
            json.loads(rs.verify_sidecar_v1(raw_bio, parent_sha, pub_hex)),
            {"error_code": "RAW_BIOMETRIC_FORBIDDEN", "message": "RAW_BIOMETRIC_FORBIDDEN", "ok": False},
        )

    @classmethod
    def _signed_receipt_v0(cls, home_seed: int, ref_seed: int, match_id: str = "m1") -> tuple[str, str, str]:
        home_sk, home_kid_full = cls._keypair(home_seed)
        ref_sk, ref_kid_full = cls._keypair(ref_seed)
        home_pub = home_kid_full.removeprefix("ed25519:")
        ref_pub = ref_kid_full.removeprefix("ed25519:")
        home_kid = sha256_hex(bytes.fromhex(home_pub))[:16]
        ref_kid = sha256_hex(bytes.fromhex(ref_pub))[:16]
        unsigned = {
            "agreement": {"mismatches": [], "timelines_agree": None},
            "challenges": [],
            "checkpoints": {},
            "match": {
                "ended_ms": 2,
                "game": "demo",
                "match_id": match_id,
                "mode": "single",
                "platform": "pc",
                "scorebug_profile": "test",
                "started_ms": 1,
            },
            "players": [
                {"key_kind": "software", "player_id": "p", "pubkey": home_pub, "role": "home"}
            ],
            "referee": {"key_id": ref_kid, "key_kind": "local", "pubkey": ref_pub},
            "result": {
                "away_score": 0,
                "final_t_ms": 2,
                "home_score": 1,
                "method": "end_menu_read",
                "quarter": 1,
                "winner": "home",
            },
            "schema": "qor-receipt/v0",
            "signals": {},
            "trust_tier": "single-\u0061ttested",
        }
        payload = jcs_bytes(unsigned)
        signed = dict(
            unsigned,
            signatures={
                "players": {"home": {"key_id": home_kid, "sig": home_sk.sign(payload).hex()}},
                "referee": {"key_id": ref_kid, "sig": ref_sk.sign(payload).hex()},
            },
        )
        return jcs_bytes(signed).decode("utf-8"), home_pub, ref_pub

    def test_verify_receipt_v0_pinned_happy_and_negative_parity(self) -> None:
        receipt_str, home_pub, ref_pub = self._signed_receipt_v0(1, 2)
        ref_pins = json.dumps({"referee": ref_pub}, separators=(",", ":"))
        raw_ok = rs.verify_receipt_v0_pinned(receipt_str, ref_pins)
        parsed_ok = json.loads(raw_ok)
        self.assertEqual(raw_ok, jcs_bytes(parsed_ok).decode("utf-8"))
        self.assertEqual(
            parsed_ok,
            {
                "match_id": "m1",
                "ok": True,
                "receipt_jcs_sha256": "75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad",
                "schema": "qor-receipt/v0",
                "scope": "receipt-signatures-only",
                "trust": "caller-pinned",
                "verdict": "PASS",
                "verified_signers": ["home", "referee"],
            },
        )

        # Player-only pin also passes.
        player_pins = json.dumps(
            {"players": [{"handle": "home", "pubkey": home_pub}], "referee": None},
            separators=(",", ":"),
        )
        self.assertEqual(json.loads(rs.verify_receipt_v0_pinned(receipt_str, player_pins))["verdict"], "PASS")

        # Tampered receipt -> BAD_SIGNATURE
        tampered = receipt_str.replace('"home_score":1', '"home_score":2', 1)
        raw_tamp = rs.verify_receipt_v0_pinned(tampered, ref_pins)
        self.assertEqual(raw_tamp, '{"code":"BAD_SIGNATURE","ok":false}')

        # Wrong pin -> INTERFACE_ROLE_KEY_MISMATCH
        _, wrong_kid = self._keypair(99)
        wrong_pub = wrong_kid.removeprefix("ed25519:")
        for bad_pins in (
            json.dumps({"referee": wrong_pub}),
            json.dumps({"players": [{"handle": "home", "pubkey": wrong_pub}]}),
        ):
            self.assertEqual(
                rs.verify_receipt_v0_pinned(receipt_str, bad_pins),
                '{"code":"INTERFACE_ROLE_KEY_MISMATCH","ok":false}',
            )

        # Empty/missing pins -> NO_TRUST_ROOT
        for empty_pins in ("{}", '{"referee":null}', '{"players":[]}', '{"players":[],"referee":null}'):
            self.assertEqual(
                rs.verify_receipt_v0_pinned(receipt_str, empty_pins),
                '{"code":"NO_TRUST_ROOT","ok":false}',
            )

        # Extra key / duplicate player handle -> SCHEMA_ERROR
        for bad_schema in (
            "[]",
            json.dumps({"referee": ref_pub, "extra": 1}),
            json.dumps({"players": [{"handle": "home", "pubkey": home_pub, "extra": 1}]}),
            json.dumps({"players": [{"handle": "home", "pubkey": home_pub}, {"handle": "home", "pubkey": home_pub}]}),
        ):
            self.assertEqual(
                rs.verify_receipt_v0_pinned(receipt_str, bad_schema),
                '{"code":"SCHEMA_ERROR","ok":false}',
            )

        # Malformed hex -> PINNED_PUBKEY_INVALID
        for bad_hex in (ref_pub.upper(), ref_pub[:62], ref_pub[:62] + "zz", "ed25519:" + ref_pub):
            self.assertEqual(
                rs.verify_receipt_v0_pinned(receipt_str, json.dumps({"referee": bad_hex})),
                '{"code":"PINNED_PUBKEY_INVALID","ok":false}',
            )

    @staticmethod
    def _frame_domain(label: bytes, data: bytes) -> bytes:
        return len(label).to_bytes(8, "big") + label + len(data).to_bytes(8, "big") + data

    @classmethod
    def _signed_hash_stamp_v1(cls, seed: int, receipt_sha: str | None) -> tuple[str, str]:
        sk, kid_full = cls._keypair(seed)
        pub_hex = kid_full.removeprefix("ed25519:")
        key_id = sha256_hex(bytes.fromhex(pub_hex))[:16]
        digests: dict[str, object] = {
            "chunks": 5,
            "hand_timeline_head": "11" * 32,
            "hand_timeline_sha256": "22" * 32,
        }
        if receipt_sha is not None:
            digests["receipt_sha256"] = receipt_sha
        unsigned = {
            "alg": "Ed25519",
            "claims": (
                "Auxiliary hash-only timestamp: records when this QorTime service observed these "
                "SHA-256 digests. Not a referee match ruling, no \x67old, and does not establish "
                "capture validity or who held the controller."
            ),
            "client_nonce": "44" * 32,
            "digests": digests,
            "issued_wall_ms": 1796980000000,
            "key_id": key_id,
            "ledger_seq": 9,
            "prev_ledger_sha256": "00" * 32,
            "schema": "qortime.aux.hash_stamp.v1",
            "service": "qortime-aux-hash-stamp",
        }
        u_bytes = jcs_bytes(unsigned)
        stamp_id = hashlib.sha256(cls._frame_domain(b"QORTIME-AUX-STAMP-ID-v1", u_bytes)).hexdigest()
        sig_hex = sk.sign(cls._frame_domain(b"QORTIME-AUX-HASH-STAMP-v1", u_bytes)).hex()
        stamp = {
            "public_key": pub_hex,
            "schema": "qortime.aux.hash_stamp.v1",
            "sig": sig_hex,
            "stamp_id": stamp_id,
            "unsigned_payload": unsigned,
        }
        return jcs_bytes(stamp).decode("utf-8"), pub_hex

    def test_verify_hash_stamp_and_bundle_v1_pinned_parity(self) -> None:
        receipt_str, home_pub, ref_pub = self._signed_receipt_v0(1, 2)
        receipt_sha = sha256_hex(receipt_str.encode("utf-8"))
        stamp_str, stamp_pub = self._signed_hash_stamp_v1(14, receipt_sha)

        raw_st = rs.verify_hash_stamp_v1_pinned(stamp_str, stamp_pub)
        parsed_st = json.loads(raw_st)
        self.assertEqual(raw_st, jcs_bytes(parsed_st).decode("utf-8"))
        self.assertTrue(parsed_st["ok"])
        self.assertEqual(parsed_st["verdict"], "PASS")
        self.assertEqual(parsed_st["scope"], "hash-stamp-only")
        self.assertEqual(parsed_st["trust"], "caller-pinned")
        self.assertEqual(parsed_st["receipt_sha256"], receipt_sha)

        # Tampered stamp payload -> STAMP_ID_MISMATCH
        self.assertEqual(
            rs.verify_hash_stamp_v1_pinned(stamp_str.replace('"ledger_seq":9', '"ledger_seq":10', 1), stamp_pub),
            '{"code":"STAMP_ID_MISMATCH","ok":false}',
        )

        # Match bundle (receipt + stamp)
        manifest = jcs_bytes(
            {
                "label": "py-bundle",
                "players": [{"handle": "home", "pubkey": home_pub}],
                "referee": ref_pub,
                "roles": [],
                "schema": "qorhub.keys.v1",
                "sidecar_pubkey": None,
                "stamp_pubkey": stamp_pub,
            }
        ).decode("utf-8")
        bundle = jcs_bytes(
            {
                "hash_stamp": json.loads(stamp_str),
                "kind": "match",
                "receipt": json.loads(receipt_str),
                "schema": "qor.bundle.v1",
            }
        ).decode("utf-8")
        raw_b = rs.verify_bundle_v1_pinned(bundle, manifest)
        parsed_b = json.loads(raw_b)
        self.assertEqual(raw_b, jcs_bytes(parsed_b).decode("utf-8"))
        self.assertTrue(parsed_b["ok"])
        self.assertEqual(parsed_b["verdict"], "PASS")
        self.assertEqual(parsed_b["scope"], "bundle-match-receipt-and-stamp-only")
        self.assertEqual(parsed_b["trust"], "caller-pinned")
        self.assertEqual(parsed_b["receipt_jcs_sha256"], receipt_sha)

        # Secret key forbidden in manifest, receipt.signals, and lowercase PEM -> PRIVATE_KEY_FORBIDDEN
        bad_manifest = manifest.replace('"label":"py-bundle"', '"label":"py-bundle","seed":"00"', 1)
        self.assertEqual(
            rs.verify_bundle_v1_pinned(bundle, bad_manifest),
            '{"code":"PRIVATE_KEY_FORBIDDEN","ok":false}',
        )
        lower_pem_manifest = manifest.replace('"label":"py-bundle"', '"label":"-----begin\x20private key-----"', 1)
        self.assertEqual(
            rs.verify_bundle_v1_pinned(bundle, lower_pem_manifest),
            '{"code":"PRIVATE_KEY_FORBIDDEN","ok":false}',
        )
        sig_secret_bundle = bundle.replace('"signals":{}', '"signals":{"seed":"00"}', 1)
        self.assertEqual(
            rs.verify_bundle_v1_pinned(sig_secret_bundle, manifest),
            '{"code":"PRIVATE_KEY_FORBIDDEN","ok":false}',
        )

        # Stamp digest mismatch -> STAMP_DIGEST_MISMATCH
        wrong_stamp_str, _ = self._signed_hash_stamp_v1(14, "ff" * 32)
        bad_bundle = jcs_bytes(
            {
                "hash_stamp": json.loads(wrong_stamp_str),
                "kind": "match",
                "receipt": json.loads(receipt_str),
                "schema": "qor.bundle.v1",
            }
        ).decode("utf-8")
        self.assertEqual(
            rs.verify_bundle_v1_pinned(bad_bundle, manifest),
            '{"code":"STAMP_DIGEST_MISMATCH","ok":false}',
        )

        # Agent log bundle with commit_sha + stamp
        run_sk, run_kid = self._keypair(15)
        c1 = "aa" * 20
        e0 = self._signed_entry(0, "0" * 64, run_sk, run_kid, "trust_root", {"commit": c1})
        h0 = sha256_hex(jcs_bytes(e0))
        log_stamp_str, log_stamp_pub = self._signed_hash_stamp_v1(16, h0)
        log_manifest = jcs_bytes(
            {
                "label": "py-log-bundle",
                "roles": [{"key_id": run_kid, "role": "RUNNER"}],
                "schema": "qorhub.keys.v1",
                "stamp_pubkey": log_stamp_pub,
            }
        ).decode("utf-8")
        log_bundle = jcs_bytes(
            {
                "commit_sha": c1,
                "hash_stamp": json.loads(log_stamp_str),
                "kind": "agent_log",
                "log_entries": [e0],
                "schema": "qor.bundle.v1",
            }
        ).decode("utf-8")
        log_out = json.loads(rs.verify_bundle_v1_pinned(log_bundle, log_manifest))
        self.assertTrue(log_out["ok"])
        self.assertEqual(log_out["scope"], "bundle-agent-log-and-stamp")
        self.assertEqual(log_out["log_head_sha256"], h0)

        self.assertEqual(
            rs.verify_bundle_v1_pinned(log_bundle.replace(c1, "bb" * 20, 1), log_manifest),
            '{"code":"COMMIT_SHA_MISMATCH","ok":false}',
        )


if __name__ == "__main__":
    unittest.main()
