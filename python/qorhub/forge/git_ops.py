"""Subprocess Git wrapper (shell=False, '--' separation) and bare-repo object helpers."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .constants import GIT_ERROR, OID_RE, UPSTREAM_PUSH_FAILED, ZERO_OID, ForgeError

_GIT_ENV_STRIP = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")


def _clean_git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in _GIT_ENV_STRIP:
        env.pop(key, None)
    env.setdefault("GIT_TERMINAL_PROMPT", "0")
    if extra:
        env.update(extra)
    return env


def run_git(
    repo: str | Path | None,
    args: list[str] | tuple[str, ...],
    *,
    env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run git strictly through subprocess.run(..., shell=False, check=False)."""
    argv = ["git"]
    if repo is not None:
        argv.extend(["-C", str(repo)])
    argv.extend(args)
    return subprocess.run(
        argv,
        shell=False,
        check=False,
        capture_output=True,
        input=b"" if input_bytes is None else input_bytes,
        env=_clean_git_env(env),
        timeout=60,
    )


def init_bare_repo(path: str | Path) -> Path:
    """Create a bare Git repository at ``path`` configured for LF commits."""
    repo = Path(path)
    repo.mkdir(parents=True, exist_ok=True)
    cp = run_git(None, ["init", "--bare", "--initial-branch=main", "--", str(repo)])
    if cp.returncode != 0:
        raise ForgeError(
            GIT_ERROR,
            f"git init --bare failed: {cp.stderr.decode('utf-8', errors='replace').strip()}",
            exit_code=2,
        )
    run_git(repo, ["config", "core.autocrlf", "false"])
    return repo


def resolve_ref(repo: str | Path, ref_name: str) -> str | None:
    """Return exact 40-hex OID of ``ref_name`` in ``repo``, or ``None`` if absent."""
    cp = run_git(repo, ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref_name}^{{commit}}"])
    if cp.returncode != 0:
        return None
    oid = cp.stdout.decode("ascii", errors="replace").strip()
    return oid if OID_RE.fullmatch(oid) else None


def is_ancestor(repo: str | Path, ancestor_oid: str, descendant_oid: str) -> bool:
    """Return True iff ``ancestor_oid`` is an ancestor of ``descendant_oid``.

    Raises ``ForgeError(GIT_ERROR)`` if either object is missing or unreadable (S2).
    """
    if not OID_RE.fullmatch(ancestor_oid) or not OID_RE.fullmatch(descendant_oid):
        raise ForgeError(GIT_ERROR, f"invalid commit oid in ancestry check: {(ancestor_oid, descendant_oid)!r}", exit_code=1)
    cp = run_git(repo, ["merge-base", "--is-ancestor", "--", ancestor_oid, descendant_oid])
    if cp.returncode == 0:
        return True
    if cp.returncode == 1:
        return False
    err = cp.stderr.decode("utf-8", errors="replace").strip()
    raise ForgeError(GIT_ERROR, f"git merge-base failed (rc={cp.returncode}): {err}", exit_code=1)


def list_commit_range(repo: str | Path, old_oid: str, new_oid: str) -> list[str]:
    """Return commits in chronological order for ``old_oid..new_oid`` (or all ancestors of ``new_oid`` if new ref)."""
    if not OID_RE.fullmatch(new_oid):
        raise ForgeError(GIT_ERROR, f"invalid new_oid {new_oid!r}", exit_code=1)
    if old_oid == ZERO_OID:
        args = ["rev-list", "--reverse", "--end-of-options", new_oid]
    else:
        if not OID_RE.fullmatch(old_oid):
            raise ForgeError(GIT_ERROR, f"invalid old_oid {old_oid!r}", exit_code=1)
        args = ["rev-list", "--reverse", "--end-of-options", f"{old_oid}..{new_oid}"]
    cp = run_git(repo, args)
    if cp.returncode != 0:
        err = cp.stderr.decode("utf-8", errors="replace").strip()
        raise ForgeError(GIT_ERROR, f"git rev-list failed: {err}", exit_code=1)
    commits = [ln.strip() for ln in cp.stdout.decode("ascii", errors="replace").splitlines() if ln.strip()]
    if not commits:
        raise ForgeError(GIT_ERROR, f"empty commit range {old_oid}..{new_oid}", exit_code=1)
    return commits


def list_tree_paths(repo: str | Path, rev: str) -> list[str]:
    """Return all file paths in the tree of commit ``rev``."""
    cp = run_git(repo, ["ls-tree", "-r", "--name-only", "--end-of-options", rev])
    if cp.returncode != 0:
        err = cp.stderr.decode("utf-8", errors="replace").strip()
        raise ForgeError(GIT_ERROR, f"git ls-tree failed for {rev}: {err}", exit_code=1)
    return [ln for ln in cp.stdout.decode("utf-8", errors="replace").splitlines() if ln]


def read_blob_from_commit(repo: str | Path, rev: str, rel_path: str) -> bytes | None:
    """Read raw bytes of ``rel_path`` at commit/tree ``rev``, or ``None`` if missing."""
    cp = run_git(repo, ["cat-file", "blob", "--end-of-options", f"{rev}:{rel_path}"])
    if cp.returncode != 0:
        return None
    return cp.stdout


def rollback_ref(repo: str | Path, ref_name: str, old_oid: str | None, current_oid: str) -> None:
    """Restore ``ref_name`` from ``current_oid`` back to ``old_oid`` (or delete if newly created)."""
    if old_oid is None:
        run_git(repo, ["update-ref", "-d", "--", ref_name, current_oid])
    else:
        run_git(repo, ["update-ref", "--", ref_name, old_oid, current_oid])


def commit_files_to_ref(
    repo: str | Path,
    ref_name: str,
    files: dict[str, bytes],
    message: str,
    *,
    expected_old_oid: str | None = None,
) -> str:
    """Write an immutable tree commit atomically onto ``ref_name`` without a worktree."""
    parent_oid = resolve_ref(repo, ref_name)
    if expected_old_oid is not None:
        if expected_old_oid == ZERO_OID and parent_oid is not None:
            raise ForgeError(GIT_ERROR, f"ref {ref_name} already exists", exit_code=1)
        if expected_old_oid != ZERO_OID and parent_oid != expected_old_oid:
            raise ForgeError(GIT_ERROR, f"ref {ref_name} moved concurrently", exit_code=1)

    tree_lines: list[bytes] = []
    for rel_path in sorted(files.keys()):
        if "/" in rel_path or not rel_path or rel_path in (".", ".."):
            raise ForgeError(GIT_ERROR, f"top-level blob path required: {rel_path!r}", exit_code=2)
        cp_blob = run_git(repo, ["hash-object", "-w", "--stdin"], input_bytes=files[rel_path])
        if cp_blob.returncode != 0:
            raise ForgeError(GIT_ERROR, "git hash-object failed", exit_code=2)
        blob_oid = cp_blob.stdout.decode("ascii").strip()
        tree_lines.append(f"100644 blob {blob_oid}\t{rel_path}\n".encode("utf-8"))

    cp_tree = run_git(repo, ["mktree"], input_bytes=b"".join(tree_lines))
    if cp_tree.returncode != 0:
        raise ForgeError(GIT_ERROR, "git mktree failed", exit_code=2)
    tree_oid = cp_tree.stdout.decode("ascii").strip()

    commit_args = ["commit-tree", tree_oid]
    if parent_oid is not None:
        commit_args.extend(["-p", parent_oid])
    commit_args.extend(["-m", message])

    author_env = {
        "GIT_AUTHOR_NAME": "ConWan30",
        "GIT_AUTHOR_EMAIL": "218774523+ConWan30@users.noreply.github.com",
        "GIT_COMMITTER_NAME": "ConWan30",
        "GIT_COMMITTER_EMAIL": "218774523+ConWan30@users.noreply.github.com",
        "GIT_AUTHOR_DATE": "2026-12-11T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-12-11T00:00:00Z",
    }
    cp_commit = run_git(repo, commit_args, env=author_env)
    if cp_commit.returncode != 0:
        raise ForgeError(GIT_ERROR, "git commit-tree failed", exit_code=2)
    new_oid = cp_commit.stdout.decode("ascii").strip()

    if parent_oid is not None:
        upd_args = ["update-ref", "--", ref_name, new_oid, parent_oid]
    else:
        upd_args = ["update-ref", "--", ref_name, new_oid, ZERO_OID]
    cp_upd = run_git(repo, upd_args)
    if cp_upd.returncode != 0:
        raise ForgeError(
            GIT_ERROR,
            f"git update-ref failed: {cp_upd.stderr.decode('utf-8', errors='replace').strip()}",
            exit_code=1,
        )
    return new_oid


def push_ref_to_remote(
    repo: str | Path,
    remote: str | Path,
    local_sha: str,
    target_ref: str,
) -> None:
    """Push exact commit ``local_sha`` to ``target_ref`` on ``remote``."""
    cp = run_git(repo, ["push", "--", str(remote), f"{local_sha}:{target_ref}"])
    if cp.returncode != 0:
        err = cp.stderr.decode("utf-8", errors="replace").strip()
        raise ForgeError(
            UPSTREAM_PUSH_FAILED,
            f"upstream push failed: {err or cp.stdout.decode('utf-8', errors='replace').strip()}",
            exit_code=1,
        )
