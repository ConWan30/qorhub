"""T-0107 required test groups 11-16: determinism, table checks, rendering, wording scan, CLI, no network."""

from __future__ import annotations

import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from advance_test_support import ADV_DIR, CHECKER_DIR, REEL_DIR, World
from qorhub_advance.__main__ import main as cli_main
from qorhub_advance.machine import PRECONDITIONS, next_hop, result_bytes
from qorhub_advance.render import render_task, write_task, RenderError
from qorhub_advance.snapshot import STATES
from qorhub_advance.table import CON, TABLE, Row, check_table

# ---- wording scan list (this file is excluded from the scan) ----
BANNED = (r"who[- ]held", r"anti[- ]cheat", r"attested", r"proof[- ]of[- ]human", r"\bis Con\b",
          r"verified skill", r"\bproven\b", r"\bproves\b", r"provenance", r"\bgold(en)?\b")
ALLOWED_HEX_COLORS = {"#fcd34d"}  # MOCK amber; no gold color anywhere
HEX_COLOR = re.compile(r"(?<![0-9A-Za-z&/])#[0-9a-fA-F]{6}\b")


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli_main(list(argv))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class WorldCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = World()
        h = cls.w.heads[0]
        cls.led = cls.w.ledger(*cls.w.sanity(h))
        cls.review_snap = cls.w.snap("SANITY_OK", ledger=cls.led)
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls.tmpdir.name)

    @classmethod
    def tearDownClass(cls):
        cls.w.close()
        cls.tmpdir.cleanup()

    def write_snap(self, name, raw):
        p = self.tmp / name
        p.write_text(json.dumps(raw), encoding="utf-8")
        return p


class G11Determinism(WorldCase):
    def test_same_snapshot_same_bytes(self):
        a = result_bytes(next_hop(self.review_snap))
        b = result_bytes(next_hop(self.w.snap("SANITY_OK", ledger=self.led)))
        self.assertEqual(a, b)

    def test_two_tz_and_lang(self):
        p = self.write_snap("det.json", self.w.snap("SANITY_OK", ledger=self.led, raw=True))
        outs = []
        for tz, lang in (("UTC", "C"), ("America/Chicago", "en_US.UTF-8"), ("Asia/Kolkata", "hi_IN.UTF-8")):
            env = {"PATH": os.environ.get("PATH", ""), "TZ": tz, "LANG": lang, "LC_ALL": lang,
                   "PYTHONPATH": os.pathsep.join([str(ADV_DIR), str(REEL_DIR), str(CHECKER_DIR)])}
            for k in ("SYSTEMROOT", "SystemRoot"):
                if k in os.environ:
                    env[k] = os.environ[k]
            cp = subprocess.run([sys.executable, "-m", "qorhub_advance", "next", "--snapshot", str(p)],
                                capture_output=True, env=env, check=False)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            outs.append(cp.stdout)
            out = self.tmp / f"out-{tz.replace('/', '_')}"
            cp = subprocess.run([sys.executable, "-m", "qorhub_advance", "render", "--snapshot", str(p),
                                 "--kind", "REVIEW", "--task-id", "T-0200", "--out", str(out)],
                                capture_output=True, env=env, check=False)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            outs.append(next(out.iterdir()).read_bytes())
        self.assertEqual(len({outs[0], outs[2], outs[4]}), 1)
        self.assertEqual(len({outs[1], outs[3], outs[5]}), 1)


class G12TableChecks(unittest.TestCase):
    def test_check_table_clean(self):
        self.assertEqual(check_table(preconditions=PRECONDITIONS), [])
        code, out, _ = run_cli("check-table")
        self.assertEqual((code, json.loads(out)["ok"]), (0, True))

    def test_every_state_has_outgoing_except_closed(self):
        for s in STATES:
            has = any(r.from_state == s for r in TABLE)
            self.assertEqual(has, s != "CLOSED", s)

    def test_gated_rows_are_con(self):
        gated = [r for r in TABLE if r.gated]
        self.assertTrue(gated)
        self.assertTrue(all(r.owner == CON for r in gated))
        self.assertEqual({r.effect_id for r in TABLE if r.effect_id == "MERGE"}, {"MERGE"})
        self.assertTrue(all(r.gated for r in TABLE if r.effect_id == "MERGE"))

    def test_checks_catch_broken_tables(self):
        bad_gate = TABLE + (Row("x1", "DRAFT_UP", "QorVolution", "P_SANITY_PENDING", "RUN_SANITY", "MERGED", True),)
        self.assertTrue(any("gated row not owned by CON" in p for p in check_table(bad_gate)))
        no_out = tuple(r for r in TABLE if r.from_state != "MERGED")
        self.assertTrue(any("MERGED has no outgoing row" in p for p in check_table(no_out)))
        bad_to = TABLE + (Row("x2", "DRAFT_UP", "QorVolution", "P_SANITY_PENDING", "RUN_SANITY", "NOWHERE", False),)
        self.assertTrue(any("unknown to_state" in p for p in check_table(bad_to)))
        unreach = tuple(r for r in TABLE if r.to_state != "ESCALATED")
        self.assertTrue(any("ESCALATED unreachable" in p for p in check_table(unreach)))
        ungated_merge = tuple(r._replace(gated=False, owner="QorVolution") if r.effect_id == "MERGE" else r for r in TABLE)
        self.assertTrue(check_table(ungated_merge))
        self.assertTrue(any("not implemented" in p for p in check_table(
            TABLE + (Row("x3", "DRAFT_UP", "QorVolution", "P_NOPE", "RUN_SANITY", "DRAFT_UP", False),),
            preconditions=PRECONDITIONS)))


class G13Rendering(WorldCase):
    def _author_obs(self):
        m = json.loads(self.w.ev[self.w.heads[0]][0])
        return [st["obs_sha256"] for st in m["steps"]]

    def test_review_render(self):
        name, data = render_task(self.review_snap, "REVIEW", "T-0200")
        name2, data2 = render_task(self.w.snap("SANITY_OK", ledger=self.led), "REVIEW", "T-0200")
        self.assertEqual((name, data), (name2, data2))
        text = data.decode("utf-8")
        h = self.w.heads[0]
        self.assertEqual(name, f"T-0200-review-pr22-{h[:7]}.md")
        self.assertIn(f"`{h}`", text)
        self.assertIn("\nStatus: OPEN\n", text)
        self.assertEqual([ln for ln in text.splitlines() if ln.startswith("Status:")], ["Status: OPEN"])
        from qorhub_advance.snapshot import parse_task_text
        self.assertEqual(parse_task_text(text)["status"], "OPEN")
        self.assertEqual(parse_task_text(text)["for"], "AG-SCOUT")
        self.assertNotRegex(text, r"\bCLAIMED\b|\bDONE\b")
        self.assertIn("Reproduce before you read the author's manifest", text)
        self.assertIn("If the tip has moved, stop and write BLOCK", text)
        self.assertIn("https://github.com/ConWan30/qor-loop/pull/22", text)
        self.assertIn(self.w.script_sha, text)
        self.assertIn("t0107-auto-advance", text)
        self.assertIn("Con's words: none.", text)
        self.assertIn("For: AG-SCOUT", text)
        for obs in self._author_obs():
            self.assertNotIn(obs, text)
        self.assertNotRegex(text.lower(), r"gh pr (merge|ready)|approv|merge it|go ahead and merge")
        self.assertNotIn("{{", text)

    def test_con_words_line_quotes_ledger(self):
        w, h = self.w, self.w.heads[0]
        led = w.ledger(*(w.sanity(h) + [w.con_word(h, action="DEPLOY", msg="m-q", quote="ok to stage")]))
        _, data = render_task(w.snap("SANITY_OK", ledger=led), "REVIEW", "T-0200")
        self.assertIn('Con\'s words: "ok to stage" (2026-12-03T12:00:00-06:00, message `m-q`, action `DEPLOY`',
                      data.decode())

    def test_fix_and_recheck_render(self):
        w, h = self.w, self.w.heads[0]
        led = w.ledger(*(w.sanity(h) + [w.item("REEL_REPRODUCED", h)]))
        s = w.snap("REVIEW_DONE", ledger=led, review={"verdict": "PASS_WITH_NOTES", "verdict_head": h,
                                                      "blocking_note_ids": ["N1"]},
                   pipeline={"reviewed_head": h, "review_task": "T-0200"},
                   tasks={"T-0200": {"status": "DONE", "for": "AG-SCOUT"}})
        name, data = render_task(s, "FIX", "T-0201")
        t = data.decode()
        self.assertIn("For: AG-MAIN", t)
        self.assertIn("`N1`", t)
        self.assertIn("Fix round 1 of at most 2", t)
        self.assertNotRegex(t, r"\bCLAIMED\b|\bDONE\b")
        with self.assertRaises(RenderError):
            render_task(s, "REVIEW", "T-0201")  # not the hop the machine names
        h1 = w.heads[1]
        led1 = w.ledger(*w.sanity(h1))
        s2 = w.snap("SANITY_OK", head=h1, ledger=led1, round_n=1, pipeline={"reviewed_head": h},
                    fix={"prev_blocking_note_ids": ["N1"], "is_fast_forward": True})
        with self.assertRaises(RenderError):
            render_task(s2, "REVIEW", "T-0202")
        name, data = render_task(s2, "RECHECK", "T-0202")
        t = data.decode()
        self.assertIn("focused recheck", t)
        self.assertIn("`N1`", t)
        self.assertIn(f"`{h1}`", t)
        m = json.loads(w.ev[h][0])
        for st in m["steps"]:
            self.assertNotIn(st["obs_sha256"], t)

    def test_already_present(self):
        name, data = render_task(self.review_snap, "REVIEW", "T-0200")
        with tempfile.TemporaryDirectory() as td:
            key = next_hop(self.review_snap)["idempotency_key"]
            self.assertEqual(write_task(td, name, data, idempotency_key=key), "WRITTEN")
            before = sorted(os.listdir(td))
            self.assertEqual(write_task(td, name, data, idempotency_key=key), "ALREADY_PRESENT")
            # Same hop under another task id is still the same hop: no duplicate.
            n2, d2 = render_task(self.review_snap, "REVIEW", "T-0299")
            self.assertEqual(write_task(td, n2, d2, idempotency_key=key), "ALREADY_PRESENT")
            self.assertEqual(sorted(os.listdir(td)), before)
            self.assertEqual((Path(td) / name).read_bytes(), data)


def _added_files():
    out = []
    for p in sorted(ADV_DIR.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts and p.name != Path(__file__).name:
            out.append(p)
    return out


class G14WordingScan(unittest.TestCase):
    def test_scan_every_added_file(self):
        files = _added_files()
        self.assertGreater(len(files), 10)
        hits = []
        for p in files:
            text = p.read_text(encoding="utf-8", errors="replace")
            for pat in BANNED:
                for m in re.finditer(pat, text, flags=re.IGNORECASE if pat != r"\bis Con\b" else 0):
                    hits.append(f"{p.relative_to(ADV_DIR)}: {m.group(0)!r}")
            for m in HEX_COLOR.finditer(text):
                if m.group(0).lower() not in ALLOWED_HEX_COLORS:
                    hits.append(f"{p.relative_to(ADV_DIR)}: color {m.group(0)}")
        self.assertEqual(hits, [])

    def test_scan_catches_a_plant(self):
        for bad in ("this proves it", "gold badge", "anti-cheat", "#ffd700", "is Con"):
            found = any(re.search(p, bad, flags=re.IGNORECASE if p != r"\bis Con\b" else 0) for p in BANNED) or \
                any(m.group(0).lower() not in ALLOWED_HEX_COLORS for m in HEX_COLOR.finditer(bad))
            self.assertTrue(found, bad)


class G15Cli(WorldCase):
    def test_non_empty_out_refused(self):
        p = self.write_snap("r.json", self.w.snap("SANITY_OK", ledger=self.led, raw=True))
        out = self.tmp / "nonempty"
        out.mkdir()
        (out / "keep").write_bytes(b"k")
        code, _, _ = run_cli("render", "--snapshot", str(p), "--kind", "REVIEW", "--task-id", "T-0200", "--out", str(out))
        self.assertEqual(code, 2)
        self.assertEqual(os.listdir(out), ["keep"])

    def test_dangling_symlink_refused_no_writes(self):
        p = self.write_snap("r2.json", self.w.snap("SANITY_OK", ledger=self.led, raw=True))
        target, link = self.tmp / "nowhere", self.tmp / "link"
        try:
            os.symlink(target, link, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:  # pragma: no cover
            self.skipTest(f"symlinks unavailable: {exc}")
        code, _, _ = run_cli("render", "--snapshot", str(p), "--kind", "REVIEW", "--task-id", "T-0200", "--out", str(link))
        self.assertEqual(code, 2)
        self.assertFalse(target.exists())

    def test_next_exit_codes(self):
        w, h = self.w, self.w.heads[0]
        led = w.ledger(*(w.sanity(h) + w.review_items(h)))
        hs = self.write_snap("hs.json", w.snap("AWAITING_CON", ledger=led, review={"verdict": "PASS", "verdict_head": h},
                                               pipeline={"reviewed_head": h}, raw=True))
        code, out, _ = run_cli("next", "--snapshot", str(hs))
        self.assertEqual((code, json.loads(out)["kind"]), (10, "HARD_STOP"))
        esc = self.write_snap("esc.json", w.snap("DRAFT_UP", hops=999, raw=True))
        self.assertEqual(run_cli("next", "--snapshot", str(esc))[0], 10)
        ok = self.write_snap("ok.json", w.snap("DRAFT_UP", raw=True))
        self.assertEqual(run_cli("next", "--snapshot", str(ok))[0], 0)
        bad = self.write_snap("bad.json", {"schema": "nope"})
        self.assertEqual(run_cli("next", "--snapshot", str(bad))[0], 2)
        self.assertEqual(run_cli("next", "--snapshot", str(self.tmp / "missing.json"))[0], 2)
        code, out, _ = run_cli("table")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), len(TABLE))

    def test_render_already_present_via_tasks_dir(self):
        p = self.write_snap("r3.json", self.w.snap("SANITY_OK", ledger=self.led, raw=True))
        first = self.tmp / "first"
        self.assertEqual(run_cli("render", "--snapshot", str(p), "--kind", "REVIEW", "--task-id", "T-0200",
                                 "--out", str(first))[0], 0)
        tasks = self.tmp / "tasks"
        tasks.mkdir()
        f = next(first.iterdir())
        (tasks / f.name).write_bytes(f.read_bytes())
        second = self.tmp / "second"
        code, out, _ = run_cli("render", "--snapshot", str(p), "--kind", "REVIEW", "--task-id", "T-0200",
                               "--tasks-dir", str(tasks), "--out", str(second))
        self.assertEqual((code, json.loads(out)["result"]), (0, "ALREADY_PRESENT"))
        self.assertFalse(second.exists())
        # Wrong kind for this hop: bad input, no writes.
        third = self.tmp / "third"
        self.assertEqual(run_cli("render", "--snapshot", str(p), "--kind", "FIX", "--task-id", "T-0200",
                                 "--out", str(third))[0], 2)
        self.assertFalse(third.exists())


class G16NoNetwork(WorldCase):
    def test_commands_pass_with_sockets_disabled(self):
        def boom(*a, **k):
            raise AssertionError("network used")
        p = self.write_snap("nn.json", self.w.snap("SANITY_OK", ledger=self.led, raw=True))
        with mock.patch.object(socket, "socket", boom), mock.patch.object(socket, "create_connection", boom), \
                mock.patch.object(socket, "getaddrinfo", boom), mock.patch.object(subprocess, "Popen", boom):
            self.assertEqual(run_cli("next", "--snapshot", str(p))[0], 0)
            self.assertEqual(run_cli("render", "--snapshot", str(p), "--kind", "REVIEW", "--task-id", "T-0200",
                                     "--out", str(self.tmp / "nn-out"))[0], 0)
            self.assertEqual(run_cli("check-table")[0], 0)
            self.assertEqual(run_cli("table")[0], 0)

    def test_package_has_no_gh_git_or_network_calls(self):
        pkg = ADV_DIR / "qorhub_advance"
        for f in sorted(pkg.glob("*.py")):
            src = f.read_text(encoding="utf-8")
            for pat in (r"\bimport (socket|subprocess|urllib|http|requests)\b", r"from (socket|subprocess|urllib|http)\b",
                        r"os\.system", r"os\.popen", r"\[\s*['\"](gh|git)['\"]"):
                self.assertNotRegex(src, pat, f.name)


if __name__ == "__main__":
    unittest.main()
