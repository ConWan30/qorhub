"""T-0106 required test groups 1-10: reel record + reproduces()."""

from __future__ import annotations

import copy
import unittest

from reel_test_support import (  # noqa: F401  (sets sys.path)
    KP, TempRepoMixin, head_of, git, load_registry, pins_for, rec, resign, state_script,
)
from qorhub_reel.canon import jcs_bytes
from qorhub_reel.compare import REJECT_CODES, reproduces, reproduces_detail
from qorhub_reel.manifest import manifest_bytes, parse_manifest_bytes, reel_root, verify_manifest_sig
from qorhub_reel.script import script_sha256, validate_script


class G01SameScriptSameHeadTwoAgents(TempRepoMixin, unittest.TestCase):
    def test_reproduces_ok(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER")
        self.assertEqual(a["head_sha"], self.head)
        self.assertTrue(a["runner"]["clean_tree"])
        self.assertEqual(a["reel_root_sha256"], b["reel_root_sha256"])
        self.assertEqual(reproduces(a, b, pins_for(a)), (True, []))
        # Also from the exact bytes written to disk.
        self.assertEqual(reproduces(manifest_bytes(a), manifest_bytes(b), pins_for(a)), (True, []))

    def test_refusal_step_is_recorded_as_refused(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        self.assertEqual([s["outcome"] for s in a["steps"]], ["OK", "OK", "REFUSED"])
        self.assertEqual(a["coverage"], {"ok_steps": 2, "refuse_steps": 1})


class G02OneByteObservationChange(TempRepoMixin, unittest.TestCase):
    def test_step_diverged_names_seq(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        reg = dict(load_registry())
        orig = reg["check_signed_flag"]

        def off_by_one_byte(entry):
            out = orig(entry)
            return {"accepted": out["accepted"] + "x"}  # one extra byte in the JCS observation
        reg["check_signed_flag"] = off_by_one_byte
        b = rec(self.repo, "QorProof", "REPRODUCER", registry=reg)
        d = reproduces_detail(a, b, pins_for(a))
        self.assertFalse(d["ok"])
        self.assertEqual(d["reject_codes"], ["REEL_STEP_DIVERGED"])
        self.assertEqual(d["diverged_seqs"], [1])
        self.assertEqual(reproduces(a, b, pins_for(a)), (False, ["REEL_STEP_DIVERGED"]))

    def test_outcome_not_meeting_expect_is_diverged_even_if_both_agree(self):
        reg = dict(load_registry())
        reg["check_signed_flag"] = lambda entry: {"accepted": entry["id"]}  # guard removed: never refuses
        a = rec(self.repo, "AG-MAIN", "AUTHOR", registry=reg)
        b = rec(self.repo, "QorProof", "REPRODUCER", registry=reg)
        ok, codes = reproduces(a, b, pins_for(a))
        self.assertFalse(ok)
        self.assertIn("REEL_STEP_DIVERGED", codes)
        self.assertIn("REEL_NO_REFUSAL_STEP", codes)
        self.assertEqual(reproduces_detail(a, b, pins_for(a))["diverged_seqs"], [2])


class G03DifferentHead(TempRepoMixin, unittest.TestCase):
    def test_head_mismatch_checked_first(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        (self.repo / "file.txt").write_bytes(b"changed\n")
        git(self.repo, "commit", "-q", "-am", "second")
        b = rec(self.repo, "AG-MAIN", "REPRODUCER")  # also self-reproduced: must not be reported
        self.assertNotEqual(a["head_sha"], b["head_sha"])
        self.assertEqual(reproduces(a, b, pins_for(a)), (False, ["REEL_HEAD_MISMATCH"]))
        # Head under review differs from both: still only HEAD_MISMATCH, even with garbage elsewhere.
        bad = copy.deepcopy(a)
        bad["steps"] = "garbage"
        self.assertEqual(reproduces(bad, a, pins_for(a, head_sha="c" * 40)), (False, ["REEL_HEAD_MISMATCH"]))


class G04ScriptPinning(TempRepoMixin, unittest.TestCase):
    def test_script_changed_after_pin(self):
        pinned = script_sha256(state_script())
        edited = state_script()
        edited["steps"][0]["action"]["args"]["entries"].append("d")
        validate_script(edited)
        a = rec(self.repo, "AG-MAIN", "AUTHOR", script=edited)
        b = rec(self.repo, "QorProof", "REPRODUCER", script=edited)
        self.assertNotEqual(a["script_sha256"], pinned)
        self.assertEqual(reproduces(a, b, pins_for(a, script_sha256=pinned)), (False, ["REEL_SCRIPT_CHANGED"]))

    def test_script_never_pinned(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER")
        p = pins_for(a)
        del p["script_sha256"]
        self.assertEqual(reproduces(a, b, p), (False, ["REEL_SCRIPT_UNPINNED"]))
        self.assertEqual(reproduces(a, b, pins_for(a, script_sha256=None)), (False, ["REEL_SCRIPT_UNPINNED"]))


class G05NoRefusalStep(TempRepoMixin, unittest.TestCase):
    def test_happy_path_only(self):
        s = state_script()
        s["steps"] = s["steps"][:2]  # drop the REFUSE step, script still declares a guard
        a = rec(self.repo, "AG-MAIN", "AUTHOR", script=s)
        b = rec(self.repo, "QorProof", "REPRODUCER", script=s)
        p = pins_for(a, script_sha256=script_sha256(s))
        self.assertEqual(reproduces(a, b, p), (False, ["REEL_NO_REFUSAL_STEP"]))
        # A missing declares_guard pin fails closed (treated as true).
        del p["declares_guard"]
        self.assertEqual(reproduces(a, b, p), (False, ["REEL_NO_REFUSAL_STEP"]))
        p["declares_guard"] = False
        self.assertEqual(reproduces(a, b, p), (True, []))


class G06SelfReproduced(TempRepoMixin, unittest.TestCase):
    def test_author_reproduces_own_reel(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "AG-MAIN", "REPRODUCER")
        self.assertEqual(reproduces(a, b, pins_for(a)), (False, ["REEL_SELF_REPRODUCED"]))

    def test_same_key_different_name_is_self(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER")
        b2 = copy.deepcopy(b)
        b2.pop("sig")
        b2 = dict(b2, sig={"key_id": a["sig"]["key_id"], "alg": "ed25519",
                           "sig": KP.sign("AG-MAIN", jcs_bytes(b2)).hex()})
        self.assertIn("REEL_SELF_REPRODUCED", reproduces(a, b2, pins_for(a))[1])


class G07BadSignature(TempRepoMixin, unittest.TestCase):
    def test_tampered_field_after_signing(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER")
        t = copy.deepcopy(b)
        t["pr_number"] = 99
        self.assertFalse(verify_manifest_sig(t))
        self.assertEqual(reproduces(a, t, pins_for(a)), (False, ["REEL_BAD_SIG"]))
        t2 = copy.deepcopy(a)
        t2["runner"]["python"] = "3.0.0"
        self.assertEqual(reproduces(t2, b, pins_for(a)), (False, ["REEL_BAD_SIG"]))

    def test_bad_signature_bytes(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER")
        t = copy.deepcopy(b)
        s = t["sig"]["sig"]
        t["sig"]["sig"] = ("1" if s[0] != "1" else "2") + s[1:]
        self.assertEqual(reproduces(a, t, pins_for(a)), (False, ["REEL_BAD_SIG"]))

    def test_untrusted_key(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER")
        p = pins_for(a, trusted_key_ids=[a["sig"]["key_id"]])
        self.assertEqual(reproduces(a, b, p), (False, ["REEL_BAD_SIG"]))
        p["trusted_key_ids"].append(b["sig"]["key_id"])
        self.assertEqual(reproduces(a, b, p), (True, []))


class G08DirtyOrUnknownTree(TempRepoMixin, unittest.TestCase):
    def test_dirty_tree(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        (self.repo / "untracked.txt").write_bytes(b"x")
        b = rec(self.repo, "QorProof", "REPRODUCER")
        self.assertIs(b["runner"]["clean_tree"], False)
        self.assertEqual(reproduces(a, b, pins_for(a)), (False, ["REEL_DIRTY_TREE"]))

    def test_git_unavailable_records_unknown(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER", git_exe="git-definitely-not-installed-qor")
        self.assertEqual(b["runner"]["clean_tree"], "UNKNOWN")
        self.assertEqual(b["runner"]["porcelain_sha256"], "UNKNOWN")
        self.assertEqual(b["head_sha"], "UNKNOWN")
        # Unknown git state also means an unknown head: rejected before anything else.
        self.assertEqual(reproduces(a, b, pins_for(a)), (False, ["REEL_HEAD_MISMATCH"]))
        # Same unknown state with the head filled in: REEL_DIRTY_TREE.
        b2 = copy.deepcopy(b)
        b2["head_sha"], b2["tree_sha"] = a["head_sha"], a["tree_sha"]
        b2 = resign(b2, "QorProof")
        self.assertEqual(reproduces(a, b2, pins_for(a)), (False, ["REEL_DIRTY_TREE"]))


class G09TimingsOnlyChange(TempRepoMixin, unittest.TestCase):
    def test_timings_outside_root(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR", timing=True)
        b = rec(self.repo, "QorProof", "REPRODUCER", timing=True)
        b = copy.deepcopy(b)
        for i, st in enumerate(b["steps"]):
            st["duration_ms"] = (a["steps"][i]["duration_ms"] or 0) + 1000 + i
        b = resign(b, "QorProof")
        self.assertNotEqual([s["duration_ms"] for s in a["steps"]], [s["duration_ms"] for s in b["steps"]])
        self.assertEqual(a["reel_root_sha256"], b["reel_root_sha256"])
        self.assertEqual(reel_root(a["steps"]), reel_root(b["steps"]))
        self.assertEqual(reproduces(a, b, pins_for(a)), (True, []))
        self.assertTrue(all(s["timing"] == "MEASURED" for s in a["steps"]))


class G10TimingHonesty(TempRepoMixin, unittest.TestCase):
    def _with(self, duration, timing):
        a = copy.deepcopy(rec(self.repo, "AG-MAIN", "AUTHOR"))
        a["steps"][0]["duration_ms"] = duration
        a["steps"][0]["timing"] = timing
        return a

    def test_null_with_measured_rejected(self):
        from qorhub_reel.canon import SchemaError
        a = self._with(None, "MEASURED")
        a.pop("sig")
        with self.assertRaises(SchemaError):
            resign(a, "AG-MAIN")
        with self.assertRaises(SchemaError):
            parse_manifest_bytes(jcs_bytes(dict(a, sig=rec(self.repo, "AG-MAIN", "AUTHOR")["sig"])))

    def test_null_with_unmeasured_accepted(self):
        a = resign(self._with(None, "UNMEASURED"), "AG-MAIN")
        self.assertEqual(parse_manifest_bytes(manifest_bytes(a))["steps"][0]["timing"], "UNMEASURED")

    def test_number_with_unmeasured_rejected(self):
        from qorhub_reel.canon import SchemaError
        with self.assertRaises(SchemaError):
            resign(self._with(12, "UNMEASURED"), "AG-MAIN")
        b = rec(self.repo, "QorProof", "REPRODUCER")
        bad = self._with(12, "UNMEASURED")  # old signature kept, schema must reject first
        self.assertEqual(reproduces(bad, b, pins_for(b)), (False, ["REEL_SCHEMA"]))


class ExtraCompareRules(TempRepoMixin, unittest.TestCase):
    def test_reel_root_formula_independent(self):
        import hashlib
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        r = bytes(32)
        for st in a["steps"]:
            r = hashlib.sha256(r + st["step_id"].encode() + b"\0" + st["expect"].encode() + b"\0"
                               + bytes.fromhex(st["obs_sha256"])).digest()
        self.assertEqual(a["reel_root_sha256"], r.hex())
        steps = copy.deepcopy(a["steps"])
        steps[0]["obs_sha256"] = "0" * 64
        self.assertNotEqual(reel_root(steps), r.hex())

    def test_non_bool_declares_guard_fails_closed(self):
        s = state_script()
        s["steps"] = s["steps"][:2]
        a = rec(self.repo, "AG-MAIN", "AUTHOR", script=s)
        b = rec(self.repo, "QorProof", "REPRODUCER", script=s)
        p = pins_for(a, script_sha256=script_sha256(s), declares_guard="false")
        self.assertEqual(reproduces(a, b, p), (False, ["REEL_NO_REFUSAL_STEP"]))

    def test_reject_code_list_is_exact(self):
        self.assertEqual(REJECT_CODES, (
            "REEL_HEAD_MISMATCH", "REEL_TREE_MISMATCH", "REEL_SCRIPT_UNPINNED", "REEL_SCRIPT_CHANGED",
            "REEL_STEP_DIVERGED", "REEL_NO_REFUSAL_STEP", "REEL_SELF_REPRODUCED", "REEL_BAD_SIG",
            "REEL_DIRTY_TREE", "REEL_NETWORK_SEEN", "REEL_SCHEMA", "REEL_ORDER"))

    def test_network_seen(self):
        import sys

        def dial(**_):
            # Raise the same audit event socket.getaddrinfo raises, without any socket call.
            sys.audit("socket.getaddrinfo", "example.invalid", 80, 0, 0, 0)
            return {"never": True}
        reg = dict(load_registry(), chain_tip=dial)
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER", registry=reg)
        self.assertEqual(b["runner"]["network"], "SEEN")
        self.assertEqual(b["runner"]["network_check"], "AUDIT_HOOK")
        codes = reproduces(a, b, pins_for(a))[1]
        self.assertIn("REEL_NETWORK_SEEN", codes)

    def test_roles_swapped_is_order(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER")
        self.assertEqual(reproduces(b, a, pins_for(a)), (False, ["REEL_ORDER"]))

    def test_tree_mismatch_pin(self):
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER")
        self.assertEqual(reproduces(a, b, pins_for(a, tree_sha="d" * 40)), (False, ["REEL_TREE_MISMATCH"]))

    def test_step_reorder_is_order(self):
        s = state_script()
        s["steps"] = [s["steps"][1], s["steps"][0], s["steps"][2]]
        a = rec(self.repo, "AG-MAIN", "AUTHOR")
        b = rec(self.repo, "QorProof", "REPRODUCER", script=s)
        codes = reproduces(a, b, pins_for(a))[1]
        self.assertIn("REEL_ORDER", codes)
        self.assertIn("REEL_SCRIPT_CHANGED", codes)


if __name__ == "__main__":
    unittest.main()
