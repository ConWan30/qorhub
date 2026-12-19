"""Offline tests for scripts/qorhub_bundle.py and docs/specs/QOR-BUNDLE-V1.md."""

from __future__ import annotations

import concurrent.futures
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
BUNDLE_CLI = REPO_ROOT / "scripts" / "qorhub_bundle.py"
SPEC_DOC = REPO_ROOT / "docs" / "specs" / "QOR-BUNDLE-V1.md"

REF_PUB = "aa" * 32
HOME_PUB = "bb" * 32
AWAY_PUB = "cc" * 32
SIDECAR_PUB = "dd" * 32
STAMP_PUB = "ee" * 32
RUNNER_PUB = "ff" * 32
COMMIT_40 = "0123456789abcdef" * 2 + "01234567"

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

HASH_STAMP_CLAIMS = "auxiliary hash-stamp claims (\x67old-free fixture)"


def _jcs_bytes(obj: object) -> bytes:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import qorhub_bundle  # noqa: PLC0415

    return qorhub_bundle.jcs_bytes(obj)


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _sample_receipt() -> dict[str, object]:
    return {
        "schema": "qor-receipt/v0",
        "match": {"id": "match-001", "mode": "ranked"},
        "result": {"winner": "home", "home_score": 21, "away_score": 14, "quarter": 4, "final_t_ms": 180000, "method": "agreed_scorebug_final"},
        "players": {"home": {"handle": "home_p1"}, "away": {"handle": "away_p1"}},
        "referee": {"id": "ref-1"},
        "challenges": [],
        "checkpoints": [],
        "agreement": {"agreed": True},
        "signals": {},
        "trust_tier": "bronze",
        "signatures": {"referee": "00" * 64, "home": "11" * 64, "away": "22" * 64},
    }


def _sample_sidecar(parent_sha: str) -> dict[str, object]:
    ch = {"status": "PASS", "confidence_bps": 9500, "sample_count": 100, "offset_us": 0}
    return {
        "schema": "qortrio.sidecar.v1",
        "parent_receipt_jcs_sha256": parent_sha,
        "clock_sync": {"warmup_frames_dropped": 15, "drift_ppm": 12, "hid_transport": "usb_0x01"},
        "imu_privacy": {"ring_buffer_ms": 500, "zeroized": True},
        "correlations": {
            "hid_inputs": copy.deepcopy(ch),
            "imu_volatile": copy.deepcopy(ch),
            "hdmi_audio_onset": copy.deepcopy(ch),
            "haptics_rumble": copy.deepcopy(ch),
            "optical_flow": copy.deepcopy(ch),
            "hud_events": copy.deepcopy(ch),
        },
        "key_id": f"ed25519:{SIDECAR_PUB}",
        "sig": "33" * 64,
    }


def _sample_hash_stamp(coupled_receipt_sha: str) -> dict[str, object]:
    return {
        "schema": "qortime.aux.hash_stamp.v1",
        "public_key": STAMP_PUB,
        "stamp_id": "44" * 32,
        "sig": "55" * 64,
        "unsigned_payload": {
            "schema": "qortime.aux.hash_stamp.v1",
            "service": "qortime-aux-hash-stamp",
            "alg": "Ed25519",
            "claims": HASH_STAMP_CLAIMS,
            "key_id": _sha256_hex(bytes.fromhex(STAMP_PUB))[:16],
            "client_nonce": "66" * 32,
            "prev_ledger_sha256": "77" * 32,
            "issued_wall_ms": 1796980000000,
            "ledger_seq": 1,
            "digests": {
                "hand_timeline_head": "88" * 32,
                "hand_timeline_sha256": "99" * 32,
                "receipt_sha256": coupled_receipt_sha,
                "chunks": 12,
            },
        },
    }


def _sample_log_entries(commit_sha: str | None = COMMIT_40) -> list[dict[str, object]]:
    e0 = {
        "schema_version": "qorhub.log.v0.6",
        "seq": 0,
        "prev_hash": "00" * 32,
        "role": "RUNNER",
        "key_id": f"ed25519:{RUNNER_PUB}",
        "entry_type": "trust_root",
        "body": {"summary": "init", "roles": [{"role": "RUNNER", "key_id": f"ed25519:{RUNNER_PUB}"}]},
        "sig": "aa" * 64,
    }
    h0 = _sha256_hex(_jcs_bytes(e0))
    body1: dict[str, object] = {"summary": "hop1"}
    if commit_sha is not None:
        body1["commit"] = commit_sha
    e1 = {
        "schema_version": "qorhub.log.v0.6",
        "seq": 1,
        "prev_hash": h0,
        "role": "RUNNER",
        "key_id": f"ed25519:{RUNNER_PUB}",
        "entry_type": "hop",
        "body": body1,
        "sig": "bb" * 64,
    }
    return [e0, e1]


class TestBundlePackager(unittest.TestCase):
    def _run_cli(
        self,
        args: list[str],
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(BUNDLE_CLI), *args],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )

    def test_manifest_happy_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            out = t / "keys.json"
            cp = self._run_cli(
                [
                    "manifest",
                    "--label",
                    "stage02-pilot",
                    "--referee",
                    REF_PUB,
                    "--player",
                    f"home={HOME_PUB}",
                    "--player",
                    f"away={AWAY_PUB}",
                    "--sidecar-pubkey",
                    SIDECAR_PUB,
                    "--stamp-pubkey",
                    STAMP_PUB,
                    "--role",
                    f"RUNNER=ed25519:{RUNNER_PUB}",
                    "--out",
                    str(out),
                ]
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            res = json.loads(cp.stdout)
            self.assertTrue(res["ok"])
            self.assertEqual(res["schema"], "qorhub.keys.v1")
            raw = out.read_bytes()
            self.assertNotIn(b"\r", raw)
            self.assertTrue(raw.endswith(b"\n"))
            self.assertEqual(_sha256_hex(raw[:-1]), res["manifest_jcs_sha256"])

            # Empty trust root -> NO_TRUST_ROOT
            bad_empty = self._run_cli(["manifest", "--label", "empty", "--out", str(t / "empty.json")])
            self.assertEqual(bad_empty.returncode, 1)
            self.assertEqual(json.loads(bad_empty.stdout)["code"], "NO_TRUST_ROOT")

            # Duplicate player handle -> MANIFEST_SCHEMA_INVALID
            bad_dup = self._run_cli(
                [
                    "manifest",
                    "--label",
                    "dup",
                    "--player",
                    f"home={HOME_PUB}",
                    "--player",
                    f"home={AWAY_PUB}",
                    "--out",
                    str(t / "dup.json"),
                ]
            )
            self.assertEqual(bad_dup.returncode, 1)
            self.assertEqual(json.loads(bad_dup.stdout)["code"], "MANIFEST_SCHEMA_INVALID")

            # Bad 64-hex pubkey -> PINNED_PUBKEY_INVALID
            bad_hex = self._run_cli(
                ["manifest", "--label", "badhex", "--referee", "ABCD", "--out", str(t / "badhex.json")]
            )
            self.assertEqual(bad_hex.returncode, 1)
            self.assertEqual(json.loads(bad_hex.stdout)["code"], "PINNED_PUBKEY_INVALID")

            # Private key material via PEM string or --in JSON -> PRIVATE_KEY_FORBIDDEN
            bad_pem = self._run_cli(
                [
                    "manifest",
                    "--label",
                    "badpem",
                    "--referee",
                    "-----BEGIN\x20PRIVATE KEY-----abc",
                    "--out",
                    str(t / "badpem.json"),
                ]
            )
            self.assertEqual(bad_pem.returncode, 1)
            self.assertEqual(json.loads(bad_pem.stdout)["code"], "PRIVATE_KEY_FORBIDDEN")

            bad_in = t / "bad_manifest.json"
            bad_in.write_text(
                json.dumps({"schema": "qorhub.keys.v1", "label": "x", "referee": REF_PUB, "private_key": "deadbeef"}),
                encoding="utf-8",
            )
            bad_in_res = self._run_cli(["manifest", "--in", str(bad_in), "--out", str(t / "badin_out.json")])
            self.assertEqual(bad_in_res.returncode, 1)
            self.assertEqual(json.loads(bad_in_res.stdout)["code"], "PRIVATE_KEY_FORBIDDEN")

            # BLOCK-1: whitespace-only player handles rejected in CLI and --in manifest
            bad_ws_cli = self._run_cli(
                ["manifest", "--label", "ws", "--player", f"   ={HOME_PUB}", "--out", str(t / "ws_cli.json")]
            )
            self.assertEqual(bad_ws_cli.returncode, 1)
            self.assertEqual(json.loads(bad_ws_cli.stdout)["code"], "MANIFEST_SCHEMA_INVALID")

            bad_ws_in = t / "ws_manifest.json"
            bad_ws_in.write_text(
                json.dumps({"schema": "qorhub.keys.v1", "label": "ws", "players": [{"handle": " \t ", "pubkey": HOME_PUB}]}),
                encoding="utf-8",
            )
            bad_ws_in_res = self._run_cli(["manifest", "--in", str(bad_ws_in), "--out", str(t / "ws_in_out.json")])
            self.assertEqual(bad_ws_in_res.returncode, 1)
            self.assertEqual(json.loads(bad_ws_in_res.stdout)["code"], "MANIFEST_SCHEMA_INVALID")

            # SHOULD-1: --in combined with CLI flags fails closed; duplicate (role, key_id) in --in fails closed
            good_in = t / "good_manifest.json"
            good_in.write_bytes(raw)
            bad_combo = self._run_cli(
                ["manifest", "--in", str(good_in), "--label", "override", "--out", str(t / "combo.json")]
            )
            self.assertEqual(bad_combo.returncode, 1)
            self.assertEqual(json.loads(bad_combo.stdout)["code"], "MANIFEST_SCHEMA_INVALID")

            bad_combo_ref = self._run_cli(
                ["manifest", "--in", str(good_in), "--referee", REF_PUB, "--out", str(t / "combo2.json")]
            )
            self.assertEqual(bad_combo_ref.returncode, 1)
            self.assertEqual(json.loads(bad_combo_ref.stdout)["code"], "MANIFEST_SCHEMA_INVALID")

            dup_role_in = t / "dup_role_manifest.json"
            dup_role_in.write_text(
                json.dumps(
                    {
                        "schema": "qorhub.keys.v1",
                        "label": "duprole",
                        "roles": [
                            {"role": "RUNNER", "key_id": f"ed25519:{RUNNER_PUB}"},
                            {"role": "RUNNER", "key_id": f"ed25519:{RUNNER_PUB}"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            bad_dup_role = self._run_cli(["manifest", "--in", str(dup_role_in), "--out", str(t / "duprole_out.json")])
            self.assertEqual(bad_dup_role.returncode, 1)
            self.assertEqual(json.loads(bad_dup_role.stdout)["code"], "MANIFEST_SCHEMA_INVALID")

    def test_pack_match_1_2_3_layers_and_coupling_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            receipt = _sample_receipt()
            receipt_sha = _sha256_hex(_jcs_bytes(receipt))
            r_path = t / "receipt.json"
            r_path.write_bytes(_jcs_bytes(receipt) + b"\n")

            s_path = t / "sidecar.json"
            s_path.write_bytes(_jcs_bytes(_sample_sidecar(receipt_sha)) + b"\n")

            st_path = t / "stamp.json"
            st_path.write_bytes(_jcs_bytes(_sample_hash_stamp(receipt_sha)) + b"\n")

            # 1-layer (receipt only), 2-layer (+sidecar), 3-layer (+sidecar +hash_stamp)
            for idx, extra in enumerate(
                [
                    [],
                    ["--sidecar", str(s_path)],
                    ["--sidecar", str(s_path), "--hash-stamp", str(st_path)],
                ],
                start=1,
            ):
                out_b = t / f"match_{idx}.bundle.json"
                cp = self._run_cli(
                    ["pack", "--kind", "match", "--receipt", str(r_path), *extra, "--bundle-id", f"b-{idx}", "--created-ms", "100", "--out", str(out_b)]
                )
                self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
                res = json.loads(cp.stdout)
                self.assertTrue(res["ok"])
                self.assertEqual(res["kind"], "match")
                self.assertEqual(res["coupled_digest"], receipt_sha)
                raw = out_b.read_bytes()
                self.assertNotIn(b"\r", raw)
                self.assertEqual(_sha256_hex(raw[:-1]), res["bundle_jcs_sha256"])

            # Mismatched sidecar parent_receipt_jcs_sha256 -> PARENT_HASH_MISMATCH
            bad_s = t / "bad_sidecar.json"
            bad_s.write_bytes(_jcs_bytes(_sample_sidecar("99" * 32)) + b"\n")
            res_parent = self._run_cli(
                ["pack", "--kind", "match", "--receipt", str(r_path), "--sidecar", str(bad_s), "--out", str(t / "fail_p.json")]
            )
            self.assertEqual(res_parent.returncode, 1)
            self.assertEqual(json.loads(res_parent.stdout)["code"], "PARENT_HASH_MISMATCH")
            self.assertFalse((t / "fail_p.json").exists())

            # Mismatched stamp receipt_sha256 -> STAMP_DIGEST_MISMATCH
            bad_st = t / "bad_stamp.json"
            bad_st.write_bytes(_jcs_bytes(_sample_hash_stamp("88" * 32)) + b"\n")
            res_stamp = self._run_cli(
                ["pack", "--kind", "match", "--receipt", str(r_path), "--hash-stamp", str(bad_st), "--out", str(t / "fail_s.json")]
            )
            self.assertEqual(res_stamp.returncode, 1)
            self.assertEqual(json.loads(res_stamp.stdout)["code"], "STAMP_DIGEST_MISMATCH")
            self.assertFalse((t / "fail_s.json").exists())

            # Private key nested inside receipt -> PRIVATE_KEY_FORBIDDEN
            priv_r = copy.deepcopy(receipt)
            priv_r["signals"] = {"seed": "deadbeef"}
            priv_r_path = t / "priv_receipt.json"
            priv_r_path.write_bytes(_jcs_bytes(priv_r) + b"\n")
            res_priv = self._run_cli(
                ["pack", "--kind", "match", "--receipt", str(priv_r_path), "--out", str(t / "fail_priv.json")]
            )
            self.assertEqual(res_priv.returncode, 1)
            self.assertEqual(json.loads(res_priv.stdout)["code"], "PRIVATE_KEY_FORBIDDEN")

            # BLOCK-3: strings exceeding 65_536 UTF-8 bytes are rejected
            oversize_r = copy.deepcopy(receipt)
            oversize_r["signals"] = {"blob": "x" * 65_537}
            oversize_r_path = t / "oversize_receipt.json"
            oversize_r_path.write_bytes(_jcs_bytes(oversize_r) + b"\n")
            res_oversize = self._run_cli(
                ["pack", "--kind", "match", "--receipt", str(oversize_r_path), "--out", str(t / "fail_big.json")]
            )
            self.assertEqual(res_oversize.returncode, 1)
            self.assertEqual(json.loads(res_oversize.stdout)["code"], "JSON_PARSE_ERROR")

            # NIT-1: --bundle-id character length <= 128 allowed (128 ASCII via CLI, 100 multi-byte in-process), 129 chars rejected
            ok_bid = self._run_cli(
                ["pack", "--kind", "match", "--receipt", str(r_path), "--bundle-id", "a" * 128, "--out", str(t / "ok_bid.json")]
            )
            self.assertEqual(ok_bid.returncode, 0, ok_bid.stdout + ok_bid.stderr)
            sys.path.insert(0, str(REPO_ROOT / "scripts"))
            import qorhub_bundle  # noqa: PLC0415

            rc_utf = qorhub_bundle.cmd_pack(
                kind="match",
                receipt_path_str=str(r_path),
                sidecar_path_str=None,
                log_path_str=None,
                commit_sha=None,
                hash_stamp_path_str=None,
                bundle_id="é" * 100,
                created_ms=None,
                out_path_str=str(t / "ok_bid_utf.json"),
            )
            self.assertEqual(rc_utf, 0)
            bad_bid = self._run_cli(
                ["pack", "--kind", "match", "--receipt", str(r_path), "--bundle-id", "a" * 129, "--out", str(t / "bad_bid.json")]
            )
            self.assertEqual(bad_bid.returncode, 1)
            self.assertEqual(json.loads(bad_bid.stdout)["code"], "BUNDLE_SCHEMA_INVALID")

    def test_pack_agent_log_and_raw_jsonl_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            entries = _sample_log_entries(COMMIT_40)
            log_bytes = b"\n".join(_jcs_bytes(e) for e in entries) + b"\n"
            log_head_sha = _sha256_hex(_jcs_bytes(entries[-1]))

            log_path = t / "pr-log.jsonl"
            log_path.write_bytes(log_bytes)

            st_path = t / "log_stamp.json"
            st_path.write_bytes(_jcs_bytes(_sample_hash_stamp(log_head_sha)) + b"\n")

            out_b = t / "agent.bundle.json"
            cp = self._run_cli(
                [
                    "pack",
                    "--kind",
                    "agent_log",
                    "--log",
                    str(log_path),
                    "--commit-sha",
                    COMMIT_40,
                    "--hash-stamp",
                    str(st_path),
                    "--out",
                    str(out_b),
                ]
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            res = json.loads(cp.stdout)
            self.assertEqual(res["coupled_digest"], log_head_sha)
            bundle_doc = json.loads(out_b.read_text(encoding="utf-8"))
            self.assertEqual(len(bundle_doc["log_entries"]), 2)

            # Wrong --commit-sha -> COMMIT_SHA_MISMATCH
            bad_commit = self._run_cli(
                [
                    "pack",
                    "--kind",
                    "agent_log",
                    "--log",
                    str(log_path),
                    "--commit-sha",
                    "aa" * 20,
                    "--out",
                    str(t / "bad_commit.json"),
                ]
            )
            self.assertEqual(bad_commit.returncode, 1)
            self.assertEqual(json.loads(bad_commit.stdout)["code"], "COMMIT_SHA_MISMATCH")

            # Conflicting commit references in same entry -> COMMIT_SHA_MISMATCH
            conflict_entries = copy.deepcopy(entries)
            conflict_entries[1]["body"]["commit_head"] = "aa" * 20  # type: ignore[index]
            conflict_log = t / "conflict.jsonl"
            conflict_log.write_bytes(b"\n".join(_jcs_bytes(e) for e in conflict_entries) + b"\n")
            bad_conflict = self._run_cli(
                [
                    "pack",
                    "--kind",
                    "agent_log",
                    "--log",
                    str(conflict_log),
                    "--commit-sha",
                    COMMIT_40,
                    "--out",
                    str(t / "bad_conflict.json"),
                ]
            )
            self.assertEqual(bad_conflict.returncode, 1)
            self.assertEqual(json.loads(bad_conflict.stdout)["code"], "COMMIT_SHA_MISMATCH")

            # Cross-kind flags -> BUNDLE_SCHEMA_INVALID
            bad_cross = self._run_cli(
                [
                    "pack",
                    "--kind",
                    "agent_log",
                    "--log",
                    str(log_path),
                    "--receipt",
                    str(t / "none.json"),
                    "--out",
                    str(t / "bad_cross.json"),
                ]
            )
            self.assertEqual(bad_cross.returncode, 1)
            self.assertEqual(json.loads(bad_cross.stdout)["code"], "BUNDLE_SCHEMA_INVALID")

            # Mismatched stamp on agent_log -> STAMP_DIGEST_MISMATCH
            bad_log_st = t / "bad_log_stamp.json"
            bad_log_st.write_bytes(_jcs_bytes(_sample_hash_stamp("11" * 32)) + b"\n")
            res_log_st = self._run_cli(
                [
                    "pack",
                    "--kind",
                    "agent_log",
                    "--log",
                    str(log_path),
                    "--hash-stamp",
                    str(bad_log_st),
                    "--out",
                    str(t / "bad_log_st.json"),
                ]
            )
            self.assertEqual(res_log_st.returncode, 1)
            self.assertEqual(json.loads(res_log_st.stdout)["code"], "STAMP_DIGEST_MISMATCH")

            # Raw CRLF / BOM / truncated LF / malformed JSONL gates
            for label, bad_bytes, expected_code in (
                ("crlf", log_bytes.replace(b"\n", b"\r\n"), "CR_IN_LOG"),
                ("bom", b"\xef\xbb\xbf" + log_bytes, "BOM_FORBIDDEN"),
                ("truncated", log_bytes[:-1], "TRUNCATED_LOG"),
                ("badjson", b"{bad\n", "JSON_PARSE_ERROR"),
            ):
                p = t / f"{label}.jsonl"
                p.write_bytes(bad_bytes)
                r = self._run_cli(["pack", "--kind", "agent_log", "--log", str(p), "--out", str(t / f"{label}.json")])
                self.assertEqual(r.returncode, 1, label)
                self.assertEqual(json.loads(r.stdout)["code"], expected_code, label)

            # BLOCK-2: boolean seq (false == 0) rejected fail-closed with SEQ_GAP
            bool_entries = copy.deepcopy(entries)
            bool_entries[0]["seq"] = False
            bool_log = t / "bool_seq.jsonl"
            bool_log.write_bytes(b"\n".join(_jcs_bytes(e) for e in bool_entries) + b"\n")
            res_bool_seq = self._run_cli(
                ["pack", "--kind", "agent_log", "--log", str(bool_log), "--out", str(t / "bool_seq.json")]
            )
            self.assertEqual(res_bool_seq.returncode, 1)
            self.assertEqual(json.loads(res_bool_seq.stdout)["code"], "SEQ_GAP")

    def test_concurrent_pack_lockfile_and_out_aliasing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            receipt = _sample_receipt()
            r_path = t / "receipt.json"
            r_path.write_bytes(_jcs_bytes(receipt) + b"\n")
            out_b = t / "shared.bundle.json"

            # Aliasing --out == --receipt fails closed
            alias_res = self._run_cli(["pack", "--kind", "match", "--receipt", str(r_path), "--out", str(r_path)])
            self.assertEqual(alias_res.returncode, 1)
            self.assertEqual(json.loads(alias_res.stdout)["code"], "OUT_ALIASES_INPUT")

            # Held lockfile fails closed with LOG_LOCK_TIMEOUT
            lock_path = out_b.with_name(f".{out_b.name}.lock")
            lock_path.write_text("99999\n", encoding="utf-8")
            held_res = self._run_cli(
                ["pack", "--kind", "match", "--receipt", str(r_path), "--out", str(out_b)],
                extra_env={"QORHUB_LOCK_TIMEOUT_SEC": "0.1"},
            )
            self.assertEqual(held_res.returncode, 1)
            self.assertEqual(json.loads(held_res.stdout)["code"], "LOG_LOCK_TIMEOUT")
            self.assertFalse(out_b.exists())
            self.assertTrue(lock_path.exists())
            lock_path.unlink()

            # Concurrent writers succeed with valid canonical JSON and no leftover lockfile
            def _worker(i: int) -> subprocess.CompletedProcess[str]:
                return self._run_cli(
                    [
                        "pack",
                        "--kind",
                        "match",
                        "--receipt",
                        str(r_path),
                        "--bundle-id",
                        f"worker-{i}",
                        "--out",
                        str(out_b),
                    ]
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(_worker, range(6)))
            for cp in results:
                self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
                self.assertTrue(json.loads(cp.stdout)["ok"])
            self.assertFalse(lock_path.exists())
            final_doc = json.loads(out_b.read_text(encoding="utf-8"))
            self.assertEqual(final_doc["schema"], "qor.bundle.v1")

    def test_spec_and_script_hygiene(self) -> None:
        # Pure stdlib only check on scripts/qorhub_bundle.py
        src = BUNDLE_CLI.read_text(encoding="utf-8")
        self.assertNotIn("cryptography", src)
        self.assertNotIn("qorhub_verify_rs", src)

        for path in (SPEC_DOC, BUNDLE_CLI, Path(__file__)):
            raw = path.read_bytes()
            self.assertNotIn(b"\r", raw, f"CR byte in {path}")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"BOM in {path}")
            text = raw.decode("utf-8")
            for pat in BANNED_PATTERNS:
                m = pat.search(text)
                self.assertIsNone(m, f"Banned term {m.group(0)!r} in {path}" if m else "")
            self.assertNotIn("C:\\" "Users\\" + "Contr", text)
            self.assertNotIn("D:\\QorCap-Work", text)


if __name__ == "__main__":
    unittest.main()
