"""T-0106 required test groups 11, 12 and 15: the per-head monotonic evidence ledger."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from reel_test_support import CHECKER_DIR, KP, REEL_DIR, make_repo, rec, resign, pins_for  # noqa: F401
from qorhub_reel.ledger import (
    ITEMS, REQUIRED_ITEMS, LedgerError, append_line, make_line, merge_eligible, parse_ledger, tip_hash,
)
from qorhub_reel.manifest import manifest_bytes

H1 = "1" * 40
H2 = "2" * 40


def entry(item, status="PASS", head=H1, reason="", **kw):
    e = {"task_id": "T-0106", "head_sha": head, "item": item, "status": status, "reason_code": reason,
         "artifact_sha256": None, "signer_role": "QorVolution"}
    e.update(kw)
    return e


def build(*entries) -> bytes:
    data = b""
    for e in entries:
        data += make_line(data, e, KP)
    return data


def all_pass(head=H1, skip=()):
    return [entry(it, head=head) for it in REQUIRED_ITEMS if it not in skip]


def con_word(action="MERGE", msg="msg-1", head=H1):
    return entry("CON_WORD", head=head, con_word={"action": action, "quote": "yes merge it",
                                                  "ts": "2026-12-03T10:40:00-06:00", "message_id": msg})


class G11LedgerRules(unittest.TestCase):
    def test_closed_item_list(self):
        self.assertEqual(set(ITEMS), set(REQUIRED_ITEMS) | {"CON_WORD", "TRIPWIRE"})
        with self.assertRaises(LedgerError) as cm:
            build(entry("SCORE_5_OF_5"))
        self.assertEqual(cm.exception.code, "LEDGER_SCHEMA")

    def test_second_line_same_head_item_rejected(self):
        data = build(entry("SCOPE_OK"))
        with self.assertRaises(LedgerError) as cm:
            make_line(data, entry("SCOPE_OK"), KP)
        self.assertEqual(cm.exception.code, "LEDGER_NOT_MONOTONIC")
        # PASS -> FAIL is not a legal move either.
        with self.assertRaises(LedgerError):
            make_line(data, entry("SCOPE_OK", "FAIL", reason="LATE_FAIL"), KP)
        # Same item at a different head is a different key.
        make_line(data, entry("SCOPE_OK", head=H2), KP)

    def test_fail_is_absorbing(self):
        data = build(entry("SCOPE_OK", "FAIL", reason="OUT_OF_SCOPE"))
        for e in (entry("FROZEN_CLEAN"), entry("SCOPE_OK"), con_word()):
            with self.assertRaises(LedgerError) as cm:
                make_line(data, e, KP)
            self.assertEqual(cm.exception.code, "LEDGER_AFTER_FAIL")
        make_line(data, entry("SCOPE_OK", head=H2), KP)  # a new head starts empty

    def test_hand_written_line_after_fail_rejected_on_parse(self):
        data = build(entry("SCOPE_OK", "FAIL", reason="X"), entry("SCOPE_OK", head=H2))
        lines = data.split(b"\n")[:-1]
        # Forge a properly signed+chained line after the FAIL by building it at the raw level.
        import copy
        from qorhub_reel.canon import jcs_bytes, sha256_hex
        from qorhub_reel.ledger import line_signing_bytes
        line = json.loads(lines[1])
        line = copy.deepcopy(line)
        line.update(idx=2, head_sha=H1, item="FROZEN_CLEAN", prev_hash=sha256_hex(lines[1]))
        line["sig"] = KP.sign("QorVolution", line_signing_bytes(line)).hex()
        forged = data + jcs_bytes(line) + b"\n"
        with self.assertRaises(LedgerError) as cm:
            parse_ledger(forged)
        self.assertEqual(cm.exception.code, "LEDGER_AFTER_FAIL")

    def test_tamper_middle_line_breaks_chain(self):
        data = build(*all_pass())
        lines = data.split(b"\n")
        # Re-sign the edited line so only the chain can catch it.
        from qorhub_reel.canon import jcs_bytes
        from qorhub_reel.ledger import line_signing_bytes
        mid = json.loads(lines[4])
        mid["artifact_sha256"] = "a" * 64
        mid["sig"] = KP.sign("QorVolution", line_signing_bytes(mid)).hex()
        lines[4] = jcs_bytes(mid)
        with self.assertRaises(LedgerError) as cm:
            parse_ledger(b"\n".join(lines))
        self.assertEqual(cm.exception.code, "LEDGER_CHAIN")
        self.assertEqual(cm.exception.idx, 5)
        # Without re-signing, the signature catches it on the edited line itself.
        lines2 = data.split(b"\n")
        lines2[4] = lines2[4].replace(b'"artifact_sha256":null', b'"artifact_sha256":"' + b"a" * 64 + b'"')
        with self.assertRaises(LedgerError) as cm:
            parse_ledger(b"\n".join(lines2))
        self.assertEqual(cm.exception.code, "LEDGER_BAD_SIG")
        self.assertEqual(cm.exception.idx, 4)

    def test_truncation_rejected_with_committed_anchor(self):
        data = build(*all_pass())
        full_len, full_tip = len(parse_ledger(data)), tip_hash(data)
        cut = b"".join(line + b"\n" for line in data.split(b"\n")[:-1][:-2])
        # parse_ledger still accepts an unanchored prefix so append can work.
        self.assertEqual(len(parse_ledger(cut)), full_len - 2)
        for kw in ({"expected_len": full_len}, {"expected_tip": full_tip}):
            with self.assertRaises(LedgerError) as cm:
                parse_ledger(cut, **kw)
            self.assertEqual(cm.exception.code, "LEDGER_TRUNCATED")
        parse_ledger(data, expected_len=full_len, expected_tip=full_tip)
        # A cut inside a line (no trailing LF) is always caught, with or without an anchor.
        with self.assertRaises(LedgerError):
            parse_ledger(data[:-5])
        # Cutting off a later TRIPWIRE is rejected against the committed full tip/len.
        with_trip = build(*all_pass(), entry("TRIPWIRE", "FAIL", reason="NO_PROGRESS"))
        trip_tip, trip_len = tip_hash(with_trip), len(parse_ledger(with_trip))
        with self.assertRaises(LedgerError) as cm:
            parse_ledger(data, expected_tip=trip_tip)
        self.assertEqual(cm.exception.code, "LEDGER_TRUNCATED")
        with self.assertRaises(LedgerError) as cm:
            parse_ledger(data, expected_len=trip_len)
        self.assertEqual(cm.exception.code, "LEDGER_TRUNCATED")
        parse_ledger(with_trip, expected_tip=trip_tip, expected_len=trip_len)

    def test_review_verdict_before_reproducer_rejected(self):
        before = [entry(it) for it in REQUIRED_ITEMS if it not in ("REEL_REPRODUCED", "REVIEW_VERDICT")]
        data = build(*before)
        with self.assertRaises(LedgerError) as cm:
            make_line(data, entry("REVIEW_VERDICT"), KP)
        self.assertEqual(cm.exception.code, "LEDGER_REPRODUCE_ORDER")
        # Reproducer first, then verdict, is accepted.
        mid = data + make_line(data, entry("REEL_REPRODUCED"), KP)
        mid = mid + make_line(mid, entry("REVIEW_VERDICT"), KP)
        self.assertEqual([ln["item"] for ln in parse_ledger(mid)][-2:], ["REEL_REPRODUCED", "REVIEW_VERDICT"])

    def test_na_rules(self):
        build(entry("REEL_AUTHOR", "NA", reason="DOCS_ONLY_DIFF"))
        for e in (entry("REEL_AUTHOR", "NA"), entry("SCOPE_OK", "NA", reason="DOCS_ONLY_DIFF")):
            with self.assertRaises(LedgerError):
                build(e)

    def test_con_word_reuse_rejected(self):
        data = build(con_word("MERGE", "msg-1"))
        for e in (con_word("DEPLOY", "msg-1"), con_word("MERGE", "msg-1", head=H2)):
            with self.assertRaises(LedgerError) as cm:
                make_line(data, e, KP)
            self.assertEqual(cm.exception.code, "APPROVAL_REUSE")
        with self.assertRaises(LedgerError) as cm:
            make_line(data, con_word("MERGE", "msg-2"), KP)  # second word for the same action+head
        self.assertEqual(cm.exception.code, "LEDGER_NOT_MONOTONIC")
        make_line(data, con_word("MERGE", "msg-2", head=H2), KP)

    def test_con_word_needs_zone(self):
        e = con_word()
        e["con_word"]["ts"] = "2026-12-03T10:40:00"
        with self.assertRaises(LedgerError):
            build(e)

    def test_append_line_file(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ledger.jsonl"
            for e in all_pass():
                append_line(p, e, KP)
            self.assertEqual(len(parse_ledger(p.read_bytes())), len(REQUIRED_ITEMS))
            with self.assertRaises(LedgerError):
                append_line(p, entry("SCOPE_OK"), KP)
            self.assertEqual(len(parse_ledger(p.read_bytes())), len(REQUIRED_ITEMS))  # nothing written

    def test_non_canonical_line_rejected(self):
        data = build(entry("SCOPE_OK"))
        spaced = data.replace(b'","', b'", "', 1)
        with self.assertRaises(LedgerError):
            parse_ledger(spaced)


class G12MergeEligible(unittest.TestCase):
    _raw_a = _raw_b = None

    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as td:
            repo = make_repo(Path(td))
            cls._raw_a = rec(repo, "AG-MAIN", "AUTHOR")
            cls._raw_b = rec(repo, "QorProof", "REPRODUCER")

    @classmethod
    def reels(cls, head=H1):
        a, b = dict(cls._raw_a), dict(cls._raw_b)
        a["head_sha"] = head
        b["head_sha"] = head
        a, b = resign(a, "AG-MAIN"), resign(b, "QorProof")
        return manifest_bytes(a), manifest_bytes(b), pins_for(a)

    def el(self, data, head=H1, *, with_reels=True, **kw):
        kwargs = {"expected_tip": tip_hash(data)}
        if with_reels:
            author, repro, pins = self.reels(head)
            kwargs.update(author=author, reproducer=repro, pins=pins)
        kwargs.update(kw)
        return merge_eligible(data, head, **kwargs)

    def test_one_missing(self):
        ok, missing, failed = self.el(build(*all_pass(skip=("SUITES_GREEN",))))
        self.assertEqual((ok, missing, failed), (False, ["SUITES_GREEN"], []))

    def test_one_fail(self):
        es = all_pass(skip=("WORDING_CLEAN",)) + [entry("WORDING_CLEAN", "FAIL", reason="BANNED_PHRASE")]
        self.assertEqual(self.el(build(*es)), (False, [], ["WORDING_CLEAN"]))

    def test_tripwire(self):
        es = all_pass() + [entry("TRIPWIRE", "FAIL", reason="NO_PROGRESS")]
        self.assertEqual(self.el(build(*es)), (False, [], ["TRIPWIRE"]))

    def test_all_pass(self):
        self.assertEqual(self.el(build(*all_pass())), (True, [], []))

    def test_na_with_reason_on_reel_items(self):
        es = []
        for it in REQUIRED_ITEMS:
            if it in ("REEL_AUTHOR", "REEL_REPRODUCED"):
                es.append(entry(it, "NA", reason="DOCS_ONLY_DIFF"))
            else:
                es.append(entry(it))
        # NA reel items skip the reproduces() recompute.
        self.assertEqual(self.el(build(*es), with_reels=False), (True, [], []))

    def test_na_without_reason_is_not_eligible(self):
        good = build(*all_pass(skip=("REEL_AUTHOR",)))
        # A hand-made NA line without a reason (properly signed and chained) makes the ledger invalid.
        from qorhub_reel.canon import jcs_bytes
        from qorhub_reel.ledger import line_signing_bytes
        line = dict(entry("REEL_AUTHOR", "NA"), idx=len(REQUIRED_ITEMS) - 1, prev_hash=tip_hash(good),
                    key_id=KP.key_id("QorVolution"))
        line["sig"] = KP.sign("QorVolution", line_signing_bytes(line)).hex()
        ok, missing, failed = self.el(good + jcs_bytes(line) + b"\n", with_reels=False)
        self.assertFalse(ok)
        self.assertEqual(failed, ["LEDGER_INVALID:LEDGER_SCHEMA"])

    def test_other_head_does_not_count(self):
        data = build(*all_pass(head=H2))
        ok, missing, failed = self.el(data, H1, with_reels=False)
        self.assertFalse(ok)
        self.assertEqual(missing, list(REQUIRED_ITEMS))
        self.assertTrue(self.el(data, H2)[0])
        # Mixed: one item only at the other head.
        mixed = build(*(all_pass(skip=("SCOPE_OK",)) + [entry("SCOPE_OK", head=H2)]))
        self.assertEqual(self.el(mixed, H1), (False, ["SCOPE_OK"], []))

    def test_con_word_alone_never_eligible(self):
        self.assertEqual(self.el(build(con_word()), with_reels=False), (False, list(REQUIRED_ITEMS), []))
        withword = build(*(all_pass(skip=("REVIEW_VERDICT",)) + [con_word()]))
        self.assertEqual(self.el(withword, with_reels=False), (False, ["REVIEW_VERDICT"], []))

    def test_empty_and_garbage(self):
        # No anchor: fail closed, even on empty bytes.
        self.assertEqual(merge_eligible(b"", H1), (False, list(REQUIRED_ITEMS), ["LEDGER_INVALID:LEDGER_ANCHOR_REQUIRED"]))
        # Anchored empty ledger is valid-but-incomplete, not truncated.
        from qorhub_reel.canon import ZERO64
        self.assertEqual(merge_eligible(b"", H1, expected_len=0, expected_tip=ZERO64),
                         (False, list(REQUIRED_ITEMS), []))
        self.assertFalse(self.el(b"not json\n", with_reels=False)[0])

    def test_anchor_required_and_cut_ledger_rejected(self):
        data = build(*all_pass())
        self.assertEqual(merge_eligible(data, H1),
                         (False, list(REQUIRED_ITEMS), ["LEDGER_INVALID:LEDGER_ANCHOR_REQUIRED"]))
        with_trip = build(*all_pass(), entry("TRIPWIRE", "FAIL", reason="NO_PROGRESS"))
        # Cut at a line boundary (drop the TRIPWIRE). Against the committed full tip this REJECTs,
        # rather than looking eligible.
        ok, missing, failed = merge_eligible(data, H1, expected_tip=tip_hash(with_trip))
        self.assertFalse(ok)
        self.assertEqual(failed, ["LEDGER_INVALID:LEDGER_TRUNCATED"])
        # Positive: full tripwire ledger with its own committed tip is ineligible because of TRIPWIRE.
        self.assertEqual(self.el(with_trip), (False, [], ["TRIPWIRE"]))
        # Positive: complete all-PASS ledger with its own committed tip and matching reels.
        self.assertEqual(self.el(data), (True, [], []))

    def test_reproduce_must_match_before_verdict_is_trusted(self):
        data = build(*all_pass())
        # Negative: committed tip, but no manifests — do not trust the verdict.
        ok, missing, failed = merge_eligible(data, H1, expected_tip=tip_hash(data))
        self.assertFalse(ok)
        self.assertIn("REVIEW_VERDICT", missing)
        self.assertEqual(failed, ["REEL_REPRODUCE_UNCONFIRMED"])
        # Negative: manifests that do not reproduce (same agent = self-reproduced).
        a, _b, pins = self.reels(H1)
        bad_b = resign(dict(self._raw_b, head_sha=H1), "AG-MAIN")  # same signing key / will fail compare
        # Use a second copy signed as AG-MAIN so reproduces() fails closed.
        ok, missing, failed = merge_eligible(
            data, H1, expected_tip=tip_hash(data), author=a, reproducer=manifest_bytes(bad_b), pins=pins)
        self.assertFalse(ok)
        self.assertIn("REVIEW_VERDICT", missing)
        self.assertEqual(failed, ["REEL_REPRODUCE_UNCONFIRMED"])
        # Positive: matching author/reproducer/pins, verdict trusted.
        self.assertEqual(self.el(data), (True, [], []))

    def test_same_answer_under_two_tz_and_lang(self):
        data = build(*(all_pass(skip=("SUITES_GREEN",)) + [con_word()]))
        author, repro, pins = self.reels(H1)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            led = p / "ledger.jsonl"
            led.write_bytes(data)
            (p / "author.json").write_bytes(author)
            (p / "repro.json").write_bytes(repro)
            from qorhub_reel.canon import jcs_bytes
            (p / "pins.json").write_bytes(jcs_bytes(pins))
            code = (
                "import sys,json;from pathlib import Path;"
                "from qorhub_reel.ledger import merge_eligible, tip_hash;"
                "from qorhub_reel.canon import strict_load;"
                "root=Path(sys.argv[1]); data=root.joinpath('ledger.jsonl').read_bytes();"
                "pins=strict_load(root.joinpath('pins.json').read_bytes(),'PINS_SCHEMA');"
                "print(json.dumps(merge_eligible(data, sys.argv[2], expected_tip=tip_hash(data),"
                " author=root.joinpath('author.json').read_bytes(),"
                " reproducer=root.joinpath('repro.json').read_bytes(), pins=pins)))"
            )
            outs = []
            for tz, lang in (("UTC", "C"), ("America/Chicago", "en_US.UTF-8"), ("Asia/Tokyo", "ja_JP.UTF-8")):
                env = {"PATH": os.environ.get("PATH", ""), "TZ": tz, "LANG": lang, "LC_ALL": lang,
                       "PYTHONPATH": os.pathsep.join([str(REEL_DIR), str(CHECKER_DIR)])}
                for k in ("SYSTEMROOT", "SystemRoot", "SYSTEMDRIVE", "SystemDrive"):
                    if k in os.environ:
                        env[k] = os.environ[k]
                cp = subprocess.run([sys.executable, "-c", code, str(p), H1], capture_output=True, env=env, check=True)
                outs.append(cp.stdout)
            self.assertEqual(len(set(outs)), 1, outs)
            self.assertEqual(json.loads(outs[0]), [False, ["SUITES_GREEN"], []])


class G15SecretShapes(unittest.TestCase):
    SHAPES = (
        "ghp" "_" + "A" * 36,
        "github_pat" "_" + "B" * 30,
        "sk-" + "c" * 32,
        "AKIA" + "D" * 16,
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "password=hunter2hunter2",
        "Bearer abcdefghijklmnop1234",
        "xoxb-1234567890-abcdef",
    )

    def test_secret_in_con_word_quote_rejected(self):
        for s in self.SHAPES:
            e = con_word()
            e["con_word"]["quote"] = f"ok use {s}"
            with self.assertRaises(LedgerError) as cm:
                build(e)
            self.assertEqual(cm.exception.code, "LEDGER_SECRET_SHAPE", s)

    def test_secret_in_raw_line_rejected_on_parse(self):
        data = build(con_word())
        bad = data.replace(b"yes merge it", ("yes " + self.SHAPES[0]).encode())
        with self.assertRaises(LedgerError) as cm:
            parse_ledger(bad)
        self.assertEqual(cm.exception.code, "LEDGER_SECRET_SHAPE")

    def test_public_key_ids_and_hashes_are_not_secrets(self):
        data = build(*all_pass())
        self.assertEqual(len(parse_ledger(data)), len(REQUIRED_ITEMS))


if __name__ == "__main__":
    unittest.main()
