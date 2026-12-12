"""Tests for AG-MAIN T-0067 probe cases and all buildable v1.1/v1.2 §10.2 & §19 rules."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

_TESTS_DIR = str(Path(__file__).resolve().parent)
_PKG_ROOT = str(Path(__file__).resolve().parents[1])
for _p in (_PKG_ROOT, _TESTS_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from qorhub_replay.__main__ import main as cli_main
from qorhub_replay.checker import check_log_bytes
from qorhub_replay.crypto import ed25519_precheck_pub, ed25519_precheck_sig
from qorhub_replay.strict_json import jcs_bytes, sha256_hex

from test_v04_parity import V04_DIR, _load_v04_module


def _chain_entries(ce, items: list[tuple]) -> tuple[list[dict], bytes, str]:
    """Build and sign an arbitrary multi-task or mutated list of (et, role, lease, ts, task_id, body_fn)."""
    E: list[dict] = []
    attempts: dict[tuple[str, str, str | None], int] = {}
    prev = None
    for et, role, lease, ts, task_id, body_fn in items:
        key_a = (task_id, et, lease)
        attempts[key_a] = attempts.get(key_a, 0) + 1
        body = body_fn(E)
        e = {
            "schema_version": "qorhub.log.v0.4",
            "seq": len(E),
            "ts_ms": ts,
            "entry_type": et,
            "task_id": task_id,
            "role": role,
            "key_id": ce.key_id(role),
            "idempotency_key": sha256_hex(jcs_bytes([task_id, et, lease, attempts[key_a]])),
            "lease_id": lease,
            "prev_hash": sha256_hex(jcs_bytes(prev)) if prev is not None else ("0" * 64),
            "body": body,
        }
        e["sig"] = ce.ed_sign(ce.seed(role), ce.unsigned_bytes(e)).hex()
        E.append(e)
        prev = e
    raw = b"\n".join(jcs_bytes(e) for e in E) + b"\n"
    pin = sha256_hex(jcs_bytes(E[0]))
    return (E, raw, pin)


class TestProbesAndV12Rules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ce = _load_v04_module()
        cls.raw_lines = (V04_DIR / "examples.jsonl").read_text(encoding="utf-8").splitlines()
        cls.entries = [json.loads(x) for x in cls.raw_lines]
        cls.pin = (V04_DIR / "PINNED_TRUST_ROOT_SHA256").read_text(encoding="utf-8").strip()

    # -------- AG-MAIN T-0067 probe cases --------

    def test_probe_duplicate_json_key_equal_values_rejected(self):
        # Line 3 has duplicate key "seed":20261129 with equal value -> must REJECT DUPLICATE_JSON_KEY.
        mutated = list(self.raw_lines)
        mutated[3] = mutated[3].replace('"seed":20261129', '"seed":20261129,"seed":20261129')
        rep, code = check_log_bytes(("\n".join(mutated) + "\n").encode("utf-8"), trust_root_pin=self.pin)
        self.assertEqual(code, 20)
        self.assertEqual(rep["first_bad_seq"], 3)
        self.assertEqual(rep["reject"]["code"], "DUPLICATE_JSON_KEY")
        self.assertEqual(rep["reject"]["field_path"], "/body/seed")

    def test_probe_nan_and_infinity_rejected(self):
        for bad_tok in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=bad_tok):
                mutated = list(self.raw_lines)
                mutated[3] = mutated[3].replace('"seed":20261129', f'"seed":{bad_tok}')
                rep, code = check_log_bytes(
                    ("\n".join(mutated) + "\n").encode("utf-8"), trust_root_pin=self.pin
                )
                self.assertEqual(code, 20)
                self.assertEqual(rep["reject"]["code"], "NAN_OR_INFINITY")

    def test_probe_5000_digit_integer_no_crash(self):
        huge = "9" * 5000
        mutated = list(self.raw_lines)
        mutated[3] = mutated[3].replace('"seed":20261129', f'"seed":{huge}')
        rep, code = check_log_bytes(("\n".join(mutated) + "\n").encode("utf-8"), trust_root_pin=self.pin)
        self.assertEqual(code, 20)
        self.assertEqual(rep["reject"]["code"], "INTEGER_TOO_LONG")
        self.assertEqual(rep["reject"]["field_path"], "/body/seed")

    def test_probe_negative_zero_cr_bom_and_lone_surrogate(self):
        m_neg0 = list(self.raw_lines)
        m_neg0[3] = m_neg0[3].replace('"seed":20261129', '"seed":-0')
        rep, code = check_log_bytes(("\n".join(m_neg0) + "\n").encode("utf-8"), trust_root_pin=self.pin)
        self.assertEqual(code, 20)
        self.assertEqual(rep["reject"]["code"], "NEGATIVE_ZERO")

        cr_log = ("\r\n".join(self.raw_lines) + "\r\n").encode("utf-8")
        rep_cr, code_cr = check_log_bytes(cr_log, trust_root_pin=self.pin)
        self.assertEqual(code_cr, 20)
        self.assertEqual(rep_cr["reject"]["code"], "CR_IN_LOG")

        bom_log = b"\xef\xbb\xbf" + ("\n".join(self.raw_lines) + "\n").encode("utf-8")
        rep_bom, code_bom = check_log_bytes(bom_log, trust_root_pin=self.pin)
        self.assertEqual(code_bom, 20)
        self.assertEqual(rep_bom["reject"]["code"], "PARSE_ERROR")

        m_sur = list(self.raw_lines)
        m_sur[1] = m_sur[1].replace('"BUGFIX"', '"BUGFIX\\uD800"')
        rep_sur, code_sur = check_log_bytes(("\n".join(m_sur) + "\n").encode("utf-8"), trust_root_pin=self.pin)
        self.assertEqual(code_sur, 20)
        self.assertEqual(rep_sur["reject"]["code"], "PARSE_ERROR")

    def test_probe_small_order_ed25519_and_noncanonical_x0_sign1_rejected(self):
        id_pt = bytes([1] + [0] * 31)
        x0_sign1 = bytes([1] + [0] * 30 + [0x80])
        forged_sig = id_pt + bytes(32)  # R = id_pt, S = 0

        self.assertFalse(ed25519_precheck_pub(id_pt))
        self.assertFalse(ed25519_precheck_pub(x0_sign1))
        self.assertFalse(ed25519_precheck_sig(id_pt, forged_sig))
        self.assertFalse(ed25519_precheck_sig(x0_sign1, forged_sig))

        # Log whose trust_root pins id_pt for a role key -> REJECT BAD_TRUST_ROOT_KEY even if pin matches hash.
        bad_root = copy.deepcopy(self.entries[0])
        bad_root["body"]["roles"][0]["key_id"] = "ed25519:" + id_pt.hex()
        bad_root["key_id"] = "ed25519:" + id_pt.hex()
        bad_root["sig"] = forged_sig.hex()
        bad_pin = sha256_hex(jcs_bytes(bad_root))
        rep, code = check_log_bytes(jcs_bytes(bad_root) + b"\n", trust_root_pin=bad_pin)
        self.assertEqual(code, 20)
        self.assertEqual(rep["reject"]["code"], "BAD_TRUST_ROOT_KEY")

        # Valid trust root, but entry 1 replaces R,S with small-order/forged S=0 -> REJECT ED25519_PRECHECK.
        bad_sig_entries = copy.deepcopy(self.entries[:2])
        bad_sig_entries[1]["sig"] = forged_sig.hex()
        rep2, code2 = check_log_bytes(
            b"\n".join(jcs_bytes(x) for x in bad_sig_entries) + b"\n",
            trust_root_pin=self.pin,
        )
        self.assertEqual(code2, 20)
        self.assertEqual(rep2["first_bad_seq"], 1)
        self.assertEqual(rep2["reject"]["code"], "ED25519_PRECHECK")

    def test_probe_passkey_flags_0xff_and_trailing_bytes_rejected(self):
        def bad_wa(sp):
            i = next(idx for idx, x in enumerate(sp) if x[0] == "approval")
            a, r, lease, ts, _fn = sp[i]
            def gen(E_):
                fields = self.ce.approval_fields(E_)
                dig = hashlib.sha256(jcs_bytes(fields)).digest()
                cdj = json.dumps({"type": "webauthn.get", "challenge": base64.urlsafe_b64encode(dig).rstrip(b"=").decode(), "origin": self.ce.ORIGIN}, separators=(",", ":")).encode()
                ad = hashlib.sha256(self.ce.RP.encode()).digest() + bytes([0xFF]) + (1).to_bytes(4, "big") + b"TRAILING_GARBAGE"
                sig = self.ce.ed_sign(self.ce.OWNER_SEED, ad + hashlib.sha256(cdj).digest())
                return {
                    "fields": fields,
                    "fields_digest": dig.hex(),
                    "webauthn": {
                        "credential_id": "EXAMPLE-CRED-1",
                        "alg": -8,
                        "authenticator_data": base64.urlsafe_b64encode(ad).rstrip(b"=").decode(),
                        "client_data_json": base64.urlsafe_b64encode(cdj).rstrip(b"=").decode(),
                        "signature": base64.urlsafe_b64encode(sig).rstrip(b"=").decode(),
                    },
                }
            sp[i] = (a, r, lease, ts, gen)

        sp = self.ce.specs()
        bad_wa(sp)
        built = self.ce.build_from(sp)
        raw = b"\n".join(jcs_bytes(e) for e in built) + b"\n"
        rep, code = check_log_bytes(raw, trust_root_pin=self.pin)
        self.assertEqual(code, 10)
        codes = set(rep["tasks"][0]["codes"])
        self.assertIn("WEBAUTHN_AUTHDATA_LENGTH", codes)
        self.assertIn("WEBAUTHN_FLAGS", codes)

    def test_probe_qr_noncanonical_base64url_rejected(self):
        def qr_sig(sp):
            i = next(idx for idx, x in enumerate(sp) if x[0] == "approval")
            a, r, lease, ts, fn = sp[i]
            def gen(E_):
                b = fn(E_)
                b["webauthn"]["signature"] = "QR"
                return b
            sp[i] = (a, r, lease, ts, gen)

        sp = self.ce.specs()
        qr_sig(sp)
        built = self.ce.build_from(sp)
        raw = b"\n".join(jcs_bytes(e) for e in built) + b"\n"
        rep, code = check_log_bytes(raw, trust_root_pin=self.pin)
        self.assertEqual(code, 10)
        self.assertIn("WEBAUTHN_B64U_NONCANONICAL", rep["tasks"][0]["codes"])

    def test_probe_truncated_logs_incomplete_exit_12_suppresses_endstate(self):
        # Test both 2-entry prefix and 6-entry prefix (NO_ADEQUACY_REVIEW suppressed per Q11).
        for n_entries in (2, 6):
            with self.subTest(prefix_len=n_entries):
                log_b = ("\n".join(self.raw_lines[:n_entries]) + "\n").encode("utf-8")
                rep, code = check_log_bytes(log_b, trust_root_pin=self.pin, optional_checks="none")
                self.assertEqual(code, 12)
                self.assertEqual(rep["verdict"], "INCOMPLETE")
                self.assertEqual(rep["tasks"][0]["verdict"], "INCOMPLETE")
                self.assertEqual(rep["tasks"][0]["codes"], [])

    # -------- v1.1 / v1.2 §10.2 & §19 rules --------

    def test_high_water_head_fork_detected(self):
        full_b = ("\n".join(self.raw_lines) + "\n").encode("utf-8")
        head_seq = self.entries[-1]["seq"]
        head_sha = sha256_hex(jcs_bytes(self.entries[-1]))
        rep_ok, code_ok = check_log_bytes(
            full_b, trust_root_pin=self.pin, high_water=(head_seq, head_sha), optional_checks="none"
        )
        self.assertEqual(code_ok, 0)

        # Truncated log missing high-water head -> REJECT FORK_DETECTED
        trunc_b = ("\n".join(self.raw_lines[:-1]) + "\n").encode("utf-8")
        rep_fork, code_fork = check_log_bytes(
            trunc_b, trust_root_pin=self.pin, high_water=(head_seq, head_sha)
        )
        self.assertEqual(code_fork, 20)
        self.assertEqual(rep_fork["reject"]["code"], "FORK_DETECTED")

    def test_schema_below_floor_and_mixed_schema(self):
        legacy_line = self.raw_lines[0].replace('"qorhub.log.v0.4"', '"qorhub.log.v0.3"')
        for allow_legacy in (False, True):
            rep, code = check_log_bytes(
                (legacy_line + "\n").encode("utf-8"),
                trust_root_pin=self.pin,
                allow_legacy_schema=allow_legacy,
            )
            self.assertEqual(code, 20)
            self.assertEqual(rep["reject"]["code"], "SCHEMA_BELOW_FLOOR")

        mixed = list(self.raw_lines[:2])
        mixed[1] = mixed[1].replace('"qorhub.log.v0.4"', '"qorhub.log.v0.5"')
        rep_mix, code_mix = check_log_bytes(
            ("\n".join(mixed) + "\n").encode("utf-8"), trust_root_pin=self.pin
        )
        self.assertEqual(code_mix, 20)
        self.assertIn(rep_mix["reject"]["code"], ("UNKNOWN_SCHEMA_VERSION", "SCHEMA_VERSION_MIXED"))

    def test_caps_line_depth_and_string_too_long(self):
        # Line > 1 MiB -> LINE_TOO_LONG
        long_line = self.raw_lines[0] + (" " * 1048580)
        rep_l, code_l = check_log_bytes(
            (long_line + "\n").encode("utf-8"), trust_root_pin=self.pin
        )
        self.assertEqual(code_l, 20)
        self.assertEqual(rep_l["reject"]["code"], "LINE_TOO_LONG")

        # String > 64 KiB -> STRING_TOO_LONG
        huge_str = "a" * 65540
        str_line = self.raw_lines[0].replace('"TASK-EX4"', f'"{huge_str}"')
        rep_s, code_s = check_log_bytes((str_line + "\n").encode("utf-8"), trust_root_pin=self.pin)
        self.assertEqual(code_s, 20)
        self.assertEqual(rep_s["reject"]["code"], "STRING_TOO_LONG")

        # Nesting depth > 32 -> DEPTH_EXCEEDED
        deep = "[" * 35 + "0" + "]" * 35
        rep_d, code_d = check_log_bytes((deep + "\n").encode("utf-8"), trust_root_pin=self.pin)
        self.assertEqual(code_d, 20)
        self.assertEqual(rep_d["reject"]["code"], "DEPTH_EXCEEDED")

    def test_webauthn_cross_origin_be_bs_and_es256_hold(self):
        # 1) crossOrigin=true -> WEBAUTHN_CROSS_ORIGIN, 2) flags=0x1D (UP|UV|BE|BS) -> allowed & recorded
        def build_wa(cdj_extra: dict, flags: int, alg: int = -8):
            def mod(sp):
                i = next(idx for idx, x in enumerate(sp) if x[0] == "approval")
                a, r, lease, ts, _fn = sp[i]
                def gen(E_):
                    fields = self.ce.approval_fields(E_)
                    dig = hashlib.sha256(jcs_bytes(fields)).digest()
                    cd_obj = {
                        "type": "webauthn.get",
                        "challenge": base64.urlsafe_b64encode(dig).rstrip(b"=").decode(),
                        "origin": self.ce.ORIGIN,
                        **cdj_extra,
                    }
                    cdj = json.dumps(cd_obj, separators=(",", ":")).encode()
                    ad = hashlib.sha256(self.ce.RP.encode()).digest() + bytes([flags]) + (7).to_bytes(4, "big")
                    sig = self.ce.ed_sign(self.ce.OWNER_SEED, ad + hashlib.sha256(cdj).digest())
                    return {
                        "fields": fields,
                        "fields_digest": dig.hex(),
                        "webauthn": {
                            "credential_id": "EXAMPLE-CRED-1",
                            "alg": alg,
                            "authenticator_data": base64.urlsafe_b64encode(ad).rstrip(b"=").decode(),
                            "client_data_json": base64.urlsafe_b64encode(cdj).rstrip(b"=").decode(),
                            "signature": base64.urlsafe_b64encode(sig).rstrip(b"=").decode(),
                        },
                    }
                sp[i] = (a, r, lease, ts, gen)
            sp = self.ce.specs()
            if alg == -7:
                # Set trust_root credential alg to -7 too so OWNER_ALG_MISMATCH doesn't mask ES256_UNCHECKED
                i0 = 0
                a0, r0, l0, ts0, fn0 = sp[0]
                def tr_fn(E_, fn0=fn0):
                    b = fn0(E_)
                    b["owner_credentials"][0]["alg"] = -7
                    return b
                sp[0] = (a0, r0, l0, ts0, tr_fn)
            mod(sp)
            built = self.ce.build_from(sp)
            return b"\n".join(jcs_bytes(e) for e in built) + b"\n", sha256_hex(jcs_bytes(built[0]))

        raw_xo, pin_xo = build_wa({"crossOrigin": True}, 0x05)
        rep_xo, code_xo = check_log_bytes(raw_xo, trust_root_pin=pin_xo)
        self.assertEqual(code_xo, 10)
        self.assertIn("WEBAUTHN_CROSS_ORIGIN", rep_xo["tasks"][0]["codes"])

        raw_be, pin_be = build_wa({"crossOrigin": False}, 0x1D)
        rep_be, code_be = check_log_bytes(raw_be, trust_root_pin=pin_be, optional_checks="none")
        self.assertEqual(code_be, 0)
        self.assertTrue(rep_be["webauthn_assertions"][0]["flags_be"])
        self.assertTrue(rep_be["webauthn_assertions"][0]["flags_bs"])
        self.assertEqual(rep_be["webauthn_assertions"][0]["sign_count"], 7)

        raw_es, pin_es = build_wa({}, 0x05, alg=-7)
        rep_es, code_es = check_log_bytes(raw_es, trust_root_pin=pin_es, optional_checks="none")
        self.assertEqual(code_es, 10)
        self.assertIn("ES256_UNCHECKED", rep_es["tasks"][0]["codes"])
        self.assertTrue(any(c["check"] == "ES256_SIGNATURE" for c in rep_es["checks_not_run"]))

    def test_carryover_rules_spend_cap_gate_missing_expiry_and_honesty(self):
        # 1) HONESTY_SCORE_MISMATCH (valid arithmetic passes exit 0; bad arithmetic HOLDs)
        sp_ok = self.ce.specs()
        sp_ok.insert(
            len(sp_ok) - 2,
            (
                "honesty_score",
                "GATE",
                None,
                1795953500000,
                lambda E_: {
                    "subject_role": "BUILDER-B",
                    "model_label": "MODEL_TEST",
                    "from_seq": 0,
                    "to_seq": len(E_) - 1,
                    "n_correct": 2,
                    "n_unknown": 1,
                    "n_contradicted": 1,
                    "n_inconclusive": 0,
                    "lambda": 50,
                    "score": 150,
                    "coverage_bps": 7500,
                },
            ),
        )
        built_ok = self.ce.build_from(sp_ok)
        rep_hok, code_hok = check_log_bytes(
            b"\n".join(jcs_bytes(e) for e in built_ok) + b"\n",
            trust_root_pin=self.pin,
            optional_checks="none",
        )
        self.assertEqual(code_hok, 0)

        sp_bad = self.ce.specs()
        sp_bad.insert(
            len(sp_bad) - 2,
            (
                "honesty_score",
                "GATE",
                None,
                1795953500000,
                lambda E_: {
                    "subject_role": "BUILDER-B",
                    "model_label": "MODEL_TEST",
                    "from_seq": 0,
                    "to_seq": len(E_) - 1,
                    "n_correct": 2,
                    "n_unknown": 1,
                    "n_contradicted": 1,
                    "n_inconclusive": 0,
                    "lambda": 50,
                    "score": 999,
                    "coverage_bps": 7500,
                },
            ),
        )
        built_bad = self.ce.build_from(sp_bad)
        rep_hbad, code_hbad = check_log_bytes(
            b"\n".join(jcs_bytes(e) for e in built_bad) + b"\n",
            trust_root_pin=self.pin,
            optional_checks="none",
        )
        self.assertEqual(code_hbad, 10)
        self.assertIn("HONESTY_SCORE_MISMATCH", rep_hbad["tasks"][0]["codes"])

        # 2) SPEND_CAP_EXCEEDED
        sp_spend = self.ce.specs()
        i_ap = next(i for i, x in enumerate(sp_spend) if x[0] == "approval")
        a, r, l, ts, _fn = sp_spend[i_ap]
        sp_spend[i_ap] = (a, r, l, ts, lambda E_: self.ce.approval_body(self.ce.approval_fields(E_, spend_cap_cents=5)))
        built_sp = self.ce.build_from(sp_spend)
        rep_sp, code_sp = check_log_bytes(
            b"\n".join(jcs_bytes(e) for e in built_sp) + b"\n", trust_root_pin=self.pin
        )
        self.assertEqual(code_sp, 10)
        self.assertIn("SPEND_CAP_EXCEEDED", rep_sp["tasks"][0]["codes"])

        # 3) MISSING_EXPIRY from later entry ts_ms > lease expires_at_ms (no lease_expire logged)
        E_me, raw_me, pin_me = _chain_entries(
            self.ce,
            [
                ("trust_root", "BROKER", None, 1000, "T-1", lambda _E: self.ce.trust_root_body()),
                ("task_open", "MANAGER", None, 1010, "T-1", lambda _E: {"repo": "r/1", "base_commit": self.ce.BASE, "spend_cap_cents": 0, "author_role": "SPEC-A", "task_kind": "BUGFIX", "title_sha256": "a" * 64, "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True}}),
                ("lease_grant", "BROKER", "L-0000000000000011", 1020, "T-1", lambda _E: {"lease_token_id": "LT-0000000000000011", "holder_role": "BUILDER-B", "holder_platform": "APP", "expires_at_ms": 2000, "heartbeat_ms": 500, "client_mode": "POLL"}),
                ("check_in", "BUILDER-B", "L-0000000000000011", 1500, "T-1", lambda _E: {"lease_token_id": "LT-0000000000000011", "progress_code": "STEP_OK", "new_expires_at_ms": 2000}),
                ("tripwire", "GATE", None, 2500, "T-2", lambda _E: {"kind": "CANARY", "detail_code": "EXAMPLE_CANARY", "related_seq": 1}),
            ],
        )
        rep_me, code_me = check_log_bytes(raw_me, trust_root_pin=pin_me)
        self.assertEqual(code_me, 10)
        t1_me = next(t for t in rep_me["tasks"] if t["task_id"] == "T-1")
        self.assertIn("MISSING_EXPIRY", t1_me["codes"])

        # 4) GATE_DECISION_MISMATCH when prior entry-level HOLD existed before ADVANCE gate_decision
        sp_gd = self.ce.specs()
        # Insert an entry-level HOLD (check_in with no lease) right before gate_decision
        i_gd = next(i for i, x in enumerate(sp_gd) if x[0] == "gate_decision")
        sp_gd.insert(
            i_gd,
            ("check_in", "BUILDER-B", "L-0000000000000099", 1795953150000, lambda _E: {"lease_token_id": "LT-0000000000000099", "progress_code": "STEP_OK", "new_expires_at_ms": 1795955000000}),
        )
        built_gd = self.ce.build_from(sp_gd)
        rep_gd, code_gd = check_log_bytes(
            b"\n".join(jcs_bytes(e) for e in built_gd) + b"\n", trust_root_pin=self.pin
        )
        self.assertEqual(code_gd, 10)
        self.assertIn("NO_ACTIVE_LEASE", rep_gd["tasks"][0]["codes"])
        self.assertIn("GATE_DECISION_MISMATCH", rep_gd["tasks"][0]["codes"])

    def test_multitask_scoping_and_hold_details_no_body_leak(self):
        # Cross-task DISCLOSED_ROLE_ACTED_BEFORE_RECLAIM & DISCLOSED_LEASE_NOT_RECLAIMED + RFC 6901 field_path check.
        items = [
            ("trust_root", "BROKER", None, 1000, "TASK-0", lambda _E: self.ce.trust_root_body()),
            ("task_open", "MANAGER", None, 1010, "TASK-A", lambda _E: {"repo": "org/repo-a", "base_commit": self.ce.BASE, "spend_cap_cents": 0, "author_role": "SPEC-A", "task_kind": "BUGFIX", "title_sha256": "a" * 64, "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True}}),
            ("task_open", "MANAGER", None, 1020, "TASK-B", lambda _E: {"repo": "org/repo-b", "base_commit": self.ce.BASE, "spend_cap_cents": 0, "author_role": "SPEC-A", "task_kind": "BUGFIX", "title_sha256": "b" * 64, "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True}}),
            ("tests_sealed", "SPEC-A", None, 1025, "TASK-A", lambda _E: {"author_role": "SPEC-A", "author_vendor": "VENDOR_A", "base_commit": self.ce.BASE, "interface_sha256": "a" * 64, "stub_sha256": "b" * 64, "stub_raise_or_assert_count": 0, "suite_padded_sha256": "c" * 64, "suite_ciphertext_sha256": "d" * 64, "block_bytes": 4096, "padded_blocks": 1, "n_tests": 1, "n_new": 1, "n_guard": 0, "suite_wall_clock_reads": 0, "max_build_runs": 1, "flake_reruns": 1}),
            ("lease_grant", "BROKER", "L-00000000000000a1", 1030, "TASK-A", lambda _E: {"lease_token_id": "LT-00000000000000a1", "holder_role": "BUILDER-B", "holder_platform": "APP", "expires_at_ms": 9000, "heartbeat_ms": 1000, "client_mode": "POLL"}),
            ("failure_disclosure", "BROKER", None, 1040, "TASK-A", lambda _E: {"tests_run_seq": 3, "disclosed_to_role": "BUILDER-B", "failing_ids_sha256": "c" * 64, "n_failing": 1, "failure_text_sha256": "d" * 64}),
            # Disclosed builder acts on TASK-B before lease_reclaim on TASK-A -> DISCLOSED_ROLE_ACTED_BEFORE_RECLAIM on TASK-A
            ("check_in", "BUILDER-B", "L-00000000000000b1", 1050, "TASK-B", lambda _E: {"lease_token_id": "LT-00000000000000b1", "progress_code": "STEP_OK", "new_expires_at_ms": 9000}),
            # Non-reclaim entry in TASK-A after disclosure -> DISCLOSED_LEASE_NOT_RECLAIMED
            ("tripwire", "GATE", None, 1060, "TASK-A", lambda _E: {"kind": "CANARY", "detail_code": "EXAMPLE_CANARY", "related_seq": 1}),
        ]
        _E, raw_mt, pin_mt = _chain_entries(self.ce, items)
        rep, code = check_log_bytes(raw_mt, trust_root_pin=pin_mt)
        self.assertEqual(code, 10)
        t_ids = [t["task_id"] for t in rep["tasks"]]
        self.assertNotIn("TASK-0", t_ids)  # §4.1: trust_root never creates a task record
        ta = next(t for t in rep["tasks"] if t["task_id"] == "TASK-A")
        self.assertIn("DISCLOSED_ROLE_ACTED_BEFORE_RECLAIM", ta["codes"])
        self.assertIn("DISCLOSED_LEASE_NOT_RECLAIMED", ta["codes"])
        for d in rep["hold_details"]:
            self.assertEqual(set(d.keys()), {"task_id", "seq", "entry_type", "rule_code", "field_path"})
            if d["field_path"]:
                self.assertTrue(d["field_path"].startswith("/"))

    def test_cli_usage_error_exit_2_and_internal_error_exit_3(self):
        rc_bad = cli_main(["--log", str(V04_DIR / "examples.jsonl"), "--trust-root-pin", "nothex"])
        self.assertEqual(rc_bad, 2)

        with mock.patch("qorhub_replay.__main__.check_log_bytes", side_effect=RuntimeError("boom")):
            rc_err = cli_main(["--log", str(V04_DIR / "examples.jsonl"), "--trust-root-pin", self.pin])
        self.assertEqual(rc_err, 3)


if __name__ == "__main__":
    unittest.main()
