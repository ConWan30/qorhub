"""T-0106 required test groups 13, 14 and 16, plus preview identity, adapters and script rules."""

from __future__ import annotations

import copy
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from reel_test_support import EXAMPLES, KP, REPO_ROOT, TempRepoMixin, pins_for, rec, state_script  # noqa: F401
from qorhub_reel.__main__ import main as cli_main
from qorhub_reel.canon import SchemaError, jcs_bytes
from qorhub_reel.ledger import LedgerError, make_line, parse_ledger
from qorhub_reel.manifest import manifest_bytes, parse_manifest_bytes
from qorhub_reel.preview import collect_tree, preview_id
from qorhub_reel.runner import record, validate_ui_state
from qorhub_reel.script import load_script_bytes, normalize, script_sha256
from qorhub_reel.tier2 import compare_tier2, hamming64, load_tolerance, phash64


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli_main(list(argv))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


GRID = [[(r * 9 + c) * 3 % 256 for c in range(9)] for r in range(8)]


class G13Tier2(unittest.TestCase):
    def test_no_calibration_file_means_zero_and_unmeasured(self):
        self.assertEqual(load_tolerance(None), (0, "UNMEASURED"))
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(load_tolerance(Path(td) / "tier2-calibration.json"), (0, "UNMEASURED"))

    def test_one_bit_difference_fails_at_zero(self):
        h = phash64(GRID)
        g2 = copy.deepcopy(GRID)
        g2[0][0], g2[0][1] = 10, 200  # flips only the first comparison bit
        h2 = phash64(g2)
        self.assertEqual(hamming64(h, h2), 1)
        def step(ph):
            return {"seq": 0, "frame": {"kind": "png", "sha256": "e" * 64, "phash64": ph, "bytes": 10}}
        rep = compare_tier2([step(h)], [step(h2)])
        self.assertEqual(rep["tier2_tolerance"], "UNMEASURED")
        self.assertEqual(rep["tolerance"], 0)
        self.assertFalse(rep["decides"])
        self.assertIs(rep["steps"][0]["within_tolerance"], False)
        self.assertIs(compare_tier2([step(h)], [step(h)])["steps"][0]["within_tolerance"], True)

    def test_dhash_definition(self):
        flat = [[5] * 9 for _ in range(8)]
        self.assertEqual(phash64(flat), "0" * 16)
        falling = [[255 - 20 * c for c in range(9)] for _ in range(8)]
        self.assertEqual(phash64(falling), "f" * 16)
        self.assertEqual(phash64(bytes(sum(falling, []))), "f" * 16)
        with self.assertRaises(ValueError):
            phash64(b"\0" * 71)

    def test_calibration_needs_two_hosts(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "cal.json"
            p.write_bytes(jcs_bytes({"schema": "qorhub.reel.tier2-calibration.v0", "tolerance": 3,
                                     "hosts": ["one"], "script_sha256": "a" * 64}))
            with self.assertRaises(SchemaError):
                load_tolerance(p)


class G14StrictParsing(TempRepoMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.m = rec(self.repo, "AG-MAIN", "AUTHOR")
        self.raw = manifest_bytes(self.m)

    def _rejects(self, raw):
        self.assertNotEqual(raw, self.raw, "mutation did not apply")
        with self.assertRaises(SchemaError):
            parse_manifest_bytes(raw)

    def test_manifest_round_trip(self):
        self.assertEqual(parse_manifest_bytes(self.raw), self.m)

    def test_duplicate_keys(self):
        dup = self.raw.replace(b'{"adapter":"state"', b'{"adapter":"state","adapter":"state"', 1)
        self.assertNotEqual(dup, self.raw)
        self._rejects(dup)

    def test_floats(self):
        self._rejects(self.raw.replace(b'"bytes":', b'"bytes":1.5,"x":', 1))
        m = copy.deepcopy(self.m)
        m["steps"][0]["frame"]["bytes"] = 1.0
        with self.assertRaises((SchemaError, ValueError)):
            parse_manifest_bytes(jcs_bytes(m))

    def test_unknown_fields(self):
        for path in ((), ("runner",), ("steps", 0), ("sig",), ("coverage",)):
            m = copy.deepcopy(self.m)
            tgt = m
            for p in path:
                tgt = tgt[p]
            tgt["score"] = 5
            self._rejects(jcs_bytes(m))

    def test_non_hex_hashes(self):
        for mut in (lambda m: m.__setitem__("head_sha", "G" * 40),
                    lambda m: m.__setitem__("script_sha256", "A" * 64),
                    lambda m: m["steps"][0].__setitem__("obs_sha256", "z" * 64),
                    lambda m: m.__setitem__("prev_ledger_hash", "0" * 63),
                    lambda m: m["sig"].__setitem__("sig", "x" * 128)):
            m = copy.deepcopy(self.m)
            mut(m)
            self._rejects(jcs_bytes(m))

    def test_ledger_strict(self):
        e = {"task_id": "T-0106", "head_sha": "1" * 40, "item": "SCOPE_OK", "status": "PASS", "reason_code": "",
             "artifact_sha256": None, "signer_role": "QorVolution"}
        data = make_line(b"", e, KP)
        for bad in (data.replace(b'{"artifact_sha256":null', b'{"artifact_sha256":null,"artifact_sha256":null', 1),
                    data.replace(b'"idx":0', b'"idx":0.0', 1),
                    data.replace(b'{"artifact_sha256"', b'{"aaa":1,"artifact_sha256"', 1),
                    data.replace(b'"head_sha":"1111', b'"head_sha":"XXXX', 1)):
            self.assertNotEqual(bad, data, "mutation did not apply")
            with self.assertRaises(LedgerError) as cm:
                parse_ledger(bad)
            self.assertEqual(cm.exception.code, "LEDGER_SCHEMA")
        with self.assertRaises(LedgerError):
            make_line(b"", dict(e, artifact_sha256="Z" * 64), KP)
        with self.assertRaises(LedgerError):
            make_line(b"", dict(e, score=5), KP)

    def test_script_unknown_normalize_rule_rejected(self):
        s = state_script()
        s["steps"][0]["normalize"] = ["strip_everything"]
        with self.assertRaises(SchemaError):
            script_sha256(s)
        raw = (EXAMPLES / "reel.script.cli.example.json").read_bytes().replace(b'"lf_only"', b'"lf_only","rot13"', 1)
        with self.assertRaises(SchemaError):
            load_script_bytes(raw)
        with self.assertRaises(SchemaError):
            normalize(b"x", ["rot13"])


class G16CliOutGuard(TempRepoMixin, unittest.TestCase):
    def _record_args(self, out):
        return ["record", "--script", str(EXAMPLES / "reel.script.state.example.json"), "--repo", str(self.repo),
                "--task-id", "T-0106", "--base-sha", "b" * 40, "--role", "AUTHOR", "--agent", "AG-MAIN",
                "--state-registry", str(EXAMPLES / "state_registry_example.py"), "--no-timing", "--out", str(out)]

    def test_non_empty_out_refused(self):
        out = self.tmp / "out"
        out.mkdir()
        (out / "keep.txt").write_bytes(b"keep")
        code, _, err = run_cli(*self._record_args(out))
        self.assertEqual(code, 2, err)
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["keep.txt"])

    def test_dangling_symlink_out_refused_no_writes(self):
        target = self.tmp / "nowhere"
        link = self.tmp / "out-link"
        try:
            os.symlink(target, link, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:  # pragma: no cover - Windows without privilege
            self.skipTest(f"symlinks unavailable: {exc}")
        before = sorted(p.name for p in self.tmp.iterdir())
        code, _, err = run_cli(*self._record_args(link))
        self.assertEqual(code, 2, err)
        self.assertFalse(target.exists())
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), before)

    def test_live_symlink_out_refused(self):
        target = self.tmp / "realdir"
        target.mkdir()
        link = self.tmp / "out-link2"
        try:
            os.symlink(target, link, target_is_directory=True)
        except (OSError, NotImplementedError) as exc:  # pragma: no cover
            self.skipTest(f"symlinks unavailable: {exc}")
        code, _, _ = run_cli(*self._record_args(link))
        self.assertEqual(code, 2)
        self.assertEqual(list(target.iterdir()), [])

    def test_record_compare_end_to_end_and_exit_codes(self):
        a_out, b_out = self.tmp / "a", self.tmp / "b"
        self.assertEqual(run_cli(*self._record_args(a_out))[0], 0)
        args = self._record_args(b_out)
        args[args.index("AUTHOR")] = "REPRODUCER"
        args[args.index("AG-MAIN")] = "QorProof"
        self.assertEqual(run_cli(*args)[0], 0)
        self.assertEqual(sorted(p.name for p in a_out.iterdir()), ["reel.manifest.json"])
        am = parse_manifest_bytes((a_out / "reel.manifest.json").read_bytes())
        pins = self.tmp / "pins.json"
        pins.write_bytes(jcs_bytes(pins_for(am)))
        code, out, _ = run_cli("compare", "--author", str(a_out / "reel.manifest.json"),
                               "--reproducer", str(b_out / "reel.manifest.json"), "--pins", str(pins))
        self.assertEqual(code, 0, out)
        self.assertEqual(json.loads(out)["tier2"]["tier2_tolerance"], "UNMEASURED")
        code, out, _ = run_cli("compare", "--author", str(a_out / "reel.manifest.json"),
                               "--reproducer", str(a_out / "reel.manifest.json"), "--pins", str(pins))
        self.assertEqual(code, 10)
        self.assertIn("REEL_ORDER", json.loads(out)["reject_codes"])
        code, _, _ = run_cli("compare", "--author", str(self.tmp / "missing.json"),
                             "--reproducer", str(b_out / "reel.manifest.json"), "--pins", str(pins))
        self.assertEqual(code, 2)

    def test_pin_ledger_eligible_preview_cli(self):
        code, out, _ = run_cli("pin", "--script", str(EXAMPLES / "reel.script.state.example.json"))
        self.assertEqual((code, out.strip()), (0, script_sha256(state_script())))
        self.assertEqual(run_cli("pin", "--script", str(self.tmp / "nope.json"))[0], 2)
        led = self.tmp / "led" / "ledger.jsonl"
        led.parent.mkdir()
        entry = self.tmp / "entry.json"
        entry.write_bytes((EXAMPLES / "ledger.entry.example.json").read_bytes())
        self.assertEqual(run_cli("ledger-append", "--ledger", str(led), "--entry", str(entry))[0], 0)
        self.assertEqual(run_cli("ledger-append", "--ledger", str(led), "--entry", str(entry))[0], 10)
        # Verification path requires a committed anchor.
        self.assertEqual(run_cli("ledger-check", "--ledger", str(led))[0], 10)
        self.assertEqual(run_cli("ledger-check", "--ledger", str(led), "--expected-len", "1")[0], 0)
        self.assertEqual(run_cli("ledger-check", "--ledger", str(led), "--expected-len", "2")[0], 10)
        self.assertEqual(run_cli("eligible", "--ledger", str(led), "--head", "1" * 40)[0], 10)
        self.assertEqual(run_cli("eligible", "--ledger", str(led), "--head", "1" * 40, "--expected-len", "1")[0], 10)
        example = str(EXAMPLES / "ledger.example.jsonl")
        # Placeholder example has no reel manifests: verdict is not trusted.
        code, out, _ = run_cli("eligible", "--ledger", example, "--head", "1" * 40, "--expected-len", "9")
        self.assertEqual(code, 10)
        self.assertIn("REEL_REPRODUCE_UNCONFIRMED", out)
        self.assertEqual(run_cli("ledger-check", "--ledger", str(EXAMPLES / "ledger.tampered.example.jsonl"),
                                 "--expected-len", "9")[0], 10)
        self.assertEqual(run_cli("eligible", "--ledger", str(led), "--head", "nothex")[0], 2)
        code, out, _ = run_cli("preview-id", "--root", str(self.repo), "--file", "file.txt")
        self.assertEqual((code, out.strip()), (0, preview_id({"file.txt": b"example\n"})))
        self.assertEqual(run_cli("bogus")[0], 2)


class PreviewIdentity(unittest.TestCase):
    def test_fixture_tree(self):
        files = {"index.html": b"<html></html>\n", "assets/app.js": b"console.log(1)\n"}
        pid = preview_id(files)
        import hashlib
        lines = sorted(f"{p}\0{hashlib.sha256(b).hexdigest()}\n" for p, b in files.items())
        self.assertEqual(pid, hashlib.sha256("".join(lines).encode()).hexdigest())
        self.assertEqual(pid, preview_id(list(reversed(list(files.items())))))
        self.assertEqual(pid, preview_id({"index.html": files["index.html"], "assets\\app.js": files["assets/app.js"]}))
        self.assertNotEqual(pid, preview_id(dict(files, **{"index.html": b"<html> </html>\n"})))
        for bad in ({"/abs": b""}, {"../up": b""}, {"a/./b": b""}, {}):
            with self.assertRaises(ValueError):
                preview_id(bad)

    def test_collect_tree_from_disk(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "sub").mkdir()
            (root / "a.txt").write_bytes(b"a")
            (root / "sub" / "b.txt").write_bytes(b"b")
            self.assertEqual(preview_id(collect_tree(root)), preview_id({"a.txt": b"a", "sub/b.txt": b"b"}))


class Adapters(TempRepoMixin, unittest.TestCase):
    def test_ui_state_stub_against_fixture(self):
        s = load_script_bytes((EXAMPLES / "reel.script.ui_state.example.json").read_bytes())
        kw = dict(repo_root=self.repo, task_id="T-0106", repo="ConWan30/qor-loop", pr_number=None,
                  base_sha="b" * 40, key_provider=KP, ui_fixture_dir=EXAMPLES / "ui_state", measure_timing=False)
        a = record(s, role="AUTHOR", agent="AG-MAIN", **kw)
        b = record(s, role="REPRODUCER", agent="QorProof", **kw)
        self.assertEqual([x["outcome"] for x in a["steps"]], ["OK", "REFUSED"])
        from qorhub_reel.compare import reproduces
        self.assertEqual(reproduces(a, b, {"head_sha": self.head, "script_sha256": script_sha256(s)}), (True, []))
        bad = json.loads((EXAMPLES / "ui_state" / "tampered.json").read_bytes())
        bad["entries"][1]["approved"] = True
        with self.assertRaises(SchemaError):
            validate_ui_state(bad)

    def test_cli_adapter_runs_offline_example(self):
        """Runs the example CLI script against this repo checkout (read-only; temp git clone)."""
        s = load_script_bytes((EXAMPLES / "reel.script.cli.example.json").read_bytes())
        import shutil
        work = self.tmp / "work"
        (work / "ideas").mkdir(parents=True)
        for d in ("agent-hub-reel", "agent-hub-checker"):
            shutil.copytree(REPO_ROOT / "ideas" / d, work / "ideas" / d,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        from reel_test_support import git
        git(work, "init", "-q", "-b", "main")
        git(work, "add", "-A")
        git(work, "commit", "-q", "-m", "snapshot")
        kw = dict(repo_root=work, task_id="T-0106", repo="ConWan30/qor-loop", pr_number=None,
                  base_sha="b" * 40, key_provider=KP, measure_timing=False)
        a = record(s, role="AUTHOR", agent="AG-MAIN", **kw)
        b = record(s, role="REPRODUCER", agent="QorProof", **kw)
        self.assertEqual([x["outcome"] for x in a["steps"]], ["OK", "OK", "REFUSED"])
        self.assertTrue(a["runner"]["clean_tree"], "running the script must not dirty the tree")
        self.assertEqual(a["runner"]["network_check"], "UNMEASURED")
        from qorhub_reel.compare import reproduces
        self.assertEqual(reproduces(a, b, {"head_sha": a["head_sha"], "script_sha256": script_sha256(s)}), (True, []))

    def test_cli_env_is_scrubbed(self):
        from qorhub_reel.runner import _scrubbed_env
        os.environ["HTTPS_PROXY"] = "http://127.0.0.1:9"
        os.environ["QOR_FAKE_TOKEN_FOR_TEST"] = "not-a-real-value"
        try:
            env = _scrubbed_env()
        finally:
            del os.environ["HTTPS_PROXY"]
            del os.environ["QOR_FAKE_TOKEN_FOR_TEST"]
        self.assertNotIn("HTTPS_PROXY", env)
        self.assertNotIn("QOR_FAKE_TOKEN_FOR_TEST", env)
        self.assertEqual((env["TZ"], env["LC_ALL"]), ("UTC", "C"))

    def test_normalize_rules(self):
        raw = b"\x1b[31mred\x1b[0m\r\nat 2026-12-03T10:40:00-06:00 in /x/repo/file {\"b\":1,\"a\":2}\r\n"
        out = normalize(raw, ["strip_ansi", "lf_only", "no_timestamps", "path_to_REL"], repo_root="/x/repo")
        self.assertEqual(out, b'red\nat <TS> in REL/file {"b":1,"a":2}\n')
        self.assertEqual(normalize(b'{"b":1,"a":2}\n', ["sort_keys"]), b'{"a":2,"b":1}\n')


if __name__ == "__main__":
    unittest.main()
