"""Fixtures for the T-0107 tests. EXAMPLE-ONLY keys; temp dirs only; no network; no gh/git in the engine.

The tests use ``git`` only to make a throwaway repo for real reel manifests (via the merged
``qorhub_reel.runner.record``). The engine under test never calls git.
"""

from __future__ import annotations

import copy
import importlib.util
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
ADV_DIR = REPO_ROOT / "ideas" / "agent-hub-advance"
REEL_DIR = REPO_ROOT / "ideas" / "agent-hub-reel"
CHECKER_DIR = REPO_ROOT / "ideas" / "agent-hub-checker"
for _p in (str(ADV_DIR), str(REEL_DIR), str(CHECKER_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from qorhub_reel.canon import sha256_hex  # noqa: E402
from qorhub_reel.keys import ExampleKeyProvider  # noqa: E402
from qorhub_reel.ledger import make_line, tip_hash  # noqa: E402
from qorhub_reel.manifest import manifest_bytes  # noqa: E402
from qorhub_reel.runner import record  # noqa: E402
from qorhub_reel.script import load_script_bytes, script_sha256  # noqa: E402

from qorhub_advance.snapshot import SNAPSHOT_SCHEMA, snapshot_from_dict  # noqa: E402

KP = ExampleKeyProvider()
EXAMPLES = REEL_DIR / "examples"
SANITY = ("SCOPE_OK", "FROZEN_CLEAN", "WORDING_CLEAN", "AUTHOR_EMAIL_OK", "DRAFT_STATE_OK", "SUITES_GREEN",
          "REEL_AUTHOR")
T0 = 1_764_806_400_000  # 2025-12-04 00:00 UTC, fixture clock only


def _git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_AUTHOR_NAME": "ConWan30", "GIT_AUTHOR_EMAIL": "218774523+ConWan30@users.noreply.github.com",
                "GIT_COMMITTER_NAME": "ConWan30", "GIT_COMMITTER_EMAIL": "218774523+ConWan30@users.noreply.github.com",
                "GIT_AUTHOR_DATE": "2026-12-03T00:00:00Z", "GIT_COMMITTER_DATE": "2026-12-03T00:00:00Z",
                "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env).stdout


def _registry():
    spec = importlib.util.spec_from_file_location("adv_reel_registry", EXAMPLES / "state_registry_example.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.REGISTRY


class World:
    """A throwaway git repo with two commits, and real author/reproducer manifests at each head."""

    def __init__(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-q", "-b", "main")
        self.script = load_script_bytes((EXAMPLES / "reel.script.state.example.json").read_bytes())
        self.script_sha = script_sha256(self.script)
        self.heads, self.trees, self.ev = [], [], {}
        for i in range(3):
            (self.repo / "file.txt").write_bytes(b"round %d\n" % i)
            _git(self.repo, "add", "file.txt")
            _git(self.repo, "commit", "-q", "-m", f"c{i}")
            h = _git(self.repo, "rev-parse", "HEAD").decode().strip()
            t = _git(self.repo, "rev-parse", "HEAD^{tree}").decode().strip()
            self.heads.append(h)
            self.trees.append(t)
            self.ev[h] = self._manifests(h)
        self.base = "b" * 40

    def _manifests(self, head):
        kw = dict(repo_root=self.repo, task_id="T-0107", repo="ConWan30/qor-loop", pr_number=22,
                  base_sha="b" * 40, key_provider=KP, state_registry=_registry(), measure_timing=False)
        a = record(self.script, role="AUTHOR", agent="AG-MAIN", **kw)
        r = record(self.script, role="REPRODUCER", agent="QorProof", **kw)
        assert a["head_sha"] == head
        return manifest_bytes(a), manifest_bytes(r)

    def close(self):
        self._td.cleanup()

    # ---- ledger
    def ledger(self, *entries) -> bytes:
        data = b""
        for e in entries:
            data += make_line(data, e, KP)
        return data

    def item(self, item, head, status="PASS", reason="", artifact=None, **kw):
        e = {"task_id": "T-0107", "head_sha": head, "item": item, "status": status, "reason_code": reason,
             "artifact_sha256": artifact, "signer_role": "QorVolution"}
        e.update(kw)
        return e

    def sanity(self, head, fail=()):
        """Sanity items in order. FAIL is absorbing in the merged ledger, so the list stops at the first FAIL."""
        out = []
        for e in self._sanity_all(head, fail):
            out.append(e)
            if e["status"] == "FAIL":
                break
        return out

    def _sanity_all(self, head, fail=()):
        return [self.item(i, head, "FAIL" if i in fail else "PASS", "SANITY_FAIL" if i in fail else "",
                          artifact=sha256_hex(self.ev[head][0]) if i == "REEL_AUTHOR" else None)
                for i in SANITY]

    def review_items(self, head):
        return [self.item("REEL_REPRODUCED", head, artifact=sha256_hex(self.ev[head][1])),
                self.item("REVIEW_VERDICT", head)]

    def con_word(self, head, action="MERGE", msg="con-msg-1", quote="merge PR 22"):
        return self.item("CON_WORD", head, con_word={"action": action, "quote": quote,
                                                     "ts": "2026-12-03T12:00:00-06:00", "message_id": msg})

    # ---- snapshot
    def snap(self, state, *, head=None, ledger=b"", tasks=None, review=None, fix=None, round_n=0, hops=0,
             now=T0 + 1000, entered=T0, pipeline=None, pr=True, draft=True, merged=False, evidence=True,
             consumed=(), refs=None, anchor="len", raw=False):
        head = head or self.heads[0]
        p = {"pipeline_id": "PR-22", "state": state, "entered_at_ms": entered, "build_task": "T-0107",
             "review_task": None, "fix_task": None, "repo": "ConWan30/qor-loop", "branch": "t0107-auto-advance",
             "script_sha256": self.script_sha, "reviewed_head": None}
        p.update(pipeline or {})
        t = {"T-0107": {"status": "OPEN", "for": "AG-MAIN", "script_sha256": self.script_sha}}
        t.update(tasks or {})
        nlines = ledger.count(b"\n")
        led = {"text": ledger.decode("utf-8")}
        if anchor == "len":
            led["expected_len"] = nlines
        elif anchor == "tip":
            led["expected_tip"] = tip_hash(ledger)
        ev = {}
        if evidence:
            a, r = self.ev.get(head, (None, None))
            ev = {"author_manifest": a.decode() if a else None,
                  "reproducer_manifest": r.decode() if r else None,
                  "pins": {"head_sha": head, "script_sha256": self.script_sha, "declares_guard": True}}
        d = {"schema": SNAPSHOT_SCHEMA, "pipeline": p, "tasks": t,
             "pr": ({"number": 22, "is_draft": draft, "head_sha": head, "base_sha": self.base, "merged": merged}
                    if pr else None),
             "refs": refs or {}, "ledger": led, "evidence": ev, "review": review or {}, "fix": fix,
             "consumed_con_word_ids": list(consumed), "now_ms": now, "round_n": round_n, "hops_taken": hops}
        return copy.deepcopy(d) if raw else snapshot_from_dict(d)
