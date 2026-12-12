"""Shared helpers for the T-0106 reel tests. EXAMPLE-ONLY keys; temp dirs only; no network."""

from __future__ import annotations

import copy
import importlib.util
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
REEL_DIR = REPO_ROOT / "ideas" / "agent-hub-reel"
CHECKER_DIR = REPO_ROOT / "ideas" / "agent-hub-checker"
EXAMPLES = REEL_DIR / "examples"
for _p in (str(REEL_DIR), str(CHECKER_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from qorhub_reel.canon import strict_load  # noqa: E402
from qorhub_reel.keys import ExampleKeyProvider  # noqa: E402
from qorhub_reel.manifest import sign_manifest  # noqa: E402
from qorhub_reel.runner import record  # noqa: E402
from qorhub_reel.script import load_script_bytes, script_sha256  # noqa: E402

KP = ExampleKeyProvider()
BASE = "b" * 40


def preflight_no_crlf(raw: bytes, label: str = "examples") -> bytes:
    """Fail fast with one clear line if checked-out example bytes contain CR."""
    if b"\r" in raw:
        raise RuntimeError(f"working tree has CRLF; re-checkout examples ({label})")
    return raw


def read_example_bytes(path: Path) -> bytes:
    """Read an example file and verify it does not contain CR bytes."""
    return preflight_no_crlf(path.read_bytes(), str(path))


def load_registry():
    spec = importlib.util.spec_from_file_location("reel_example_registry", EXAMPLES / "state_registry_example.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.REGISTRY


def state_script():
    return load_script_bytes(read_example_bytes(EXAMPLES / "reel.script.state.example.json"))


def git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_AUTHOR_NAME": "ConWan30", "GIT_AUTHOR_EMAIL": "218774523+ConWan30@users.noreply.github.com",
                "GIT_COMMITTER_NAME": "ConWan30", "GIT_COMMITTER_EMAIL": "218774523+ConWan30@users.noreply.github.com",
                "GIT_AUTHOR_DATE": "2026-12-03T00:00:00Z", "GIT_COMMITTER_DATE": "2026-12-03T00:00:00Z",
                "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


def make_repo(tmp: Path, content: bytes = b"example\n") -> Path:
    repo = tmp / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "file.txt").write_bytes(content)
    git(repo, "add", "file.txt")
    git(repo, "commit", "-q", "-m", "example")
    return repo


def head_of(repo: Path) -> str:
    return git(repo, "rev-parse", "HEAD").stdout.decode().strip()


def rec(repo, agent, role, *, script=None, registry=None, timing=False, **kw):
    return record(script or state_script(), repo_root=repo, task_id="T-0106", repo="ConWan30/qor-loop",
                  pr_number=None, base_sha=BASE, role=role, agent=agent, key_provider=KP,
                  state_registry=registry if registry is not None else load_registry(),
                  measure_timing=timing, **kw)


def pins_for(manifest, **over):
    p = {"head_sha": manifest["head_sha"], "script_sha256": script_sha256(state_script()), "declares_guard": True}
    p.update(over)
    return p


def resign(m, agent):
    """Re-sign an edited manifest with the given agent's EXAMPLE-ONLY key (keeps it schema-valid)."""
    m = copy.deepcopy(m)
    m.pop("sig", None)
    return sign_manifest(m, KP, agent)


class TempRepoMixin:
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.repo = make_repo(self.tmp)
        self.head = head_of(self.repo)

    def tearDown(self):
        self._td.cleanup()
