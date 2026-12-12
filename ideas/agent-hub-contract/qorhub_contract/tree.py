"""Deterministic Git tree object SHA-1 computation for plain and git-backed folders.

Why ``contract.json`` excludes itself by default:
    A package's ``contract.json`` embeds ``tree_sha`` (the SHA-1 of the package's
    code tree). Including ``contract.json`` inside that same SHA-1 digest would
    create a self-referential fixed-point cycle (changing ``tree_sha`` changes the
    bytes of ``contract.json``, which changes ``tree_sha``). Excluding
    ``"contract.json"`` by default breaks the cycle so ``contract.json`` pins the
    package's code, schemas, and tests deterministically, while the v0.6 log's
    ``contract_pin`` entry pins BOTH ``contract_sha256`` (the SHA-256 of canonical
    ``contract.json`` bytes) and ``tree_sha``.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from collections.abc import Iterable
from pathlib import Path

from .constants import CONTRACT_BAD_TREE_SHA, GIT_SHA1_RE, ContractError

_IGNORED_NAMES = frozenset({".git", "__pycache__"})
_EMPTY_TREE_SHA1 = hashlib.sha1(b"tree 0\x00").hexdigest()


def _normalize_excludes(exclude: Iterable[str]) -> frozenset[str]:
    out: set[str] = set()
    for item in exclude:
        norm = item.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.strip("/")
        if norm:
            out.add(norm)
    return frozenset(out)


def _blob_sha1(data: bytes) -> bytes:
    header = f"blob {len(data)}\x00".encode("ascii")
    return hashlib.sha1(header + data).digest()


def _tree_digest(dir_path: Path, rel_prefix: str, exclude_set: frozenset[str]) -> bytes | None:
    entries: list[tuple[bytes, bytes, bytes, bytes]] = []
    with os.scandir(dir_path) as it:
        for entry in it:
            name = entry.name
            if name in _IGNORED_NAMES:
                continue
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            if rel in exclude_set:
                continue
            name_bytes = name.encode("utf-8")
            if entry.is_symlink():
                target = os.readlink(entry.path).encode("utf-8")
                digest = _blob_sha1(target)
                entries.append((name_bytes, b"120000", name_bytes, digest))
            elif entry.is_dir(follow_symlinks=False):
                sub_digest = _tree_digest(Path(entry.path), rel, exclude_set)
                if sub_digest is not None:
                    entries.append((name_bytes + b"/", b"40000", name_bytes, sub_digest))
            elif entry.is_file(follow_symlinks=False):
                if name.endswith(".pyc"):
                    continue
                data = Path(entry.path).read_bytes()
                digest = _blob_sha1(data)
                if os.name != "nt" and (entry.stat(follow_symlinks=False).st_mode & 0o100):
                    mode = b"100755"
                else:
                    mode = b"100644"
                entries.append((name_bytes, mode, name_bytes, digest))

    if not entries:
        return None

    return _hash_tree_entries(entries)


def _hash_tree_entries(entries: list[tuple[bytes, bytes, bytes, bytes]]) -> bytes:
    entries.sort(key=lambda item: item[0])
    payload = b"".join(
        mode + b" " + name_bytes + b"\x00" + digest
        for _, mode, name_bytes, digest in entries
    )
    header = f"tree {len(payload)}\x00".encode("ascii")
    return hashlib.sha1(header + payload).digest()


def compute_tree_sha(
    folder: str | Path,
    *,
    exclude: Iterable[str] = ("contract.json",),
) -> str:
    """Compute the exact Git tree object SHA-1 (40-hex lowercase) of ``folder``.

    Works identically on a plain directory (without ``.git``) and matches
    ``git rev-parse HEAD^{tree}`` (or ``git rev-parse HEAD:<subdir>``) when
    ``exclude=()`` on a clean LF checkout.

    By default ``exclude=("contract.json",)`` skips top-level ``contract.json``
    to avoid a self-referential hash fixed-point cycle; ``contract_pin`` in the
    v0.6 log pins both ``contract_sha256`` and ``tree_sha``.
    """
    root = Path(folder)
    if not root.exists() or not root.is_dir():
        raise ContractError(
            CONTRACT_BAD_TREE_SHA,
            "/tree_sha",
            f"folder does not exist or is not a directory: {root}",
        )
    exclude_set = _normalize_excludes(exclude)
    digest = _tree_digest(root, "", exclude_set)
    if digest is None:
        return _EMPTY_TREE_SHA1
    return digest.hex()


def compute_git_tree_sha(
    repo_root: str | Path,
    commit_head: str,
    package_path: str,
    *,
    exclude: Iterable[str] = ("contract.json",),
) -> str:
    """Compute offline Git tree SHA-1 at ``commit_head:package_path`` in memory.

    Implements SPEC-v0.6 §4 Route 1 by reading direct entries of ``commit_head:package_path``
    with ``git ls-tree -z``, dropping excluded top-level entries (``contract.json`` by default),
    and hashing the binary Git tree object in memory with zero writes to ``.git/objects/``.
    """
    root = Path(repo_root)
    if not root.exists() or not root.is_dir():
        raise ContractError(
            CONTRACT_BAD_TREE_SHA,
            "/tree_sha",
            f"git repo_root does not exist or is not a directory: {root}",
        )
    if (
        not isinstance(commit_head, str)
        or not commit_head
        or commit_head.startswith("-")
        or any(ch in commit_head for ch in ("\x00", "\r", "\n"))
    ):
        raise ContractError(
            CONTRACT_BAD_TREE_SHA,
            "/tree_sha",
            "commit_head must be a non-empty Git commit ref without leading '-' or control chars",
        )
    if not isinstance(package_path, str) or any(ch in package_path for ch in ("\x00", "\r", "\n")):
        raise ContractError(
            CONTRACT_BAD_TREE_SHA,
            "/tree_sha",
            "package_path must be a relative POSIX path string",
        )
    norm_pkg = package_path.replace("\\", "/").strip("/")
    if norm_pkg.startswith("-"):
        raise ContractError(
            CONTRACT_BAD_TREE_SHA,
            "/tree_sha",
            "package_path must not start with '-'",
        )

    exclude_set = _normalize_excludes(exclude)
    for item in exclude_set:
        if "/" in item:
            raise ContractError(
                CONTRACT_BAD_TREE_SHA,
                "/tree_sha",
                f"compute_git_tree_sha only supports top-level excludes, got {item!r}",
            )

    tree_spec = f"{commit_head}^{{tree}}" if norm_pkg in ("", ".") else f"{commit_head}:{norm_pkg}"
    try:
        ls_proc = subprocess.run(
            ["git", "ls-tree", "-z", tree_spec],
            cwd=root,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise ContractError(
            CONTRACT_BAD_TREE_SHA,
            "/tree_sha",
            f"failed to invoke git ls-tree: {exc}",
        ) from exc
    if ls_proc.returncode != 0:
        err = ls_proc.stderr.decode("utf-8", errors="replace").strip()
        raise ContractError(
            CONTRACT_BAD_TREE_SHA,
            "/tree_sha",
            f"git ls-tree failed for {tree_spec!r}: {err}",
        )

    tree_entries: list[tuple[bytes, bytes, bytes, bytes]] = []
    for rec in ls_proc.stdout.split(b"\x00"):
        if not rec:
            continue
        if b"\t" not in rec:
            raise ContractError(
                CONTRACT_BAD_TREE_SHA,
                "/tree_sha",
                "malformed git ls-tree -z entry",
            )
        meta, name_bytes = rec.split(b"\t", 1)
        parts = meta.split(b" ")
        if len(parts) != 3:
            raise ContractError(
                CONTRACT_BAD_TREE_SHA,
                "/tree_sha",
                "malformed git ls-tree -z metadata",
            )
        mode_bytes, obj_type, sha_hex_bytes = parts
        if not mode_bytes or not all(48 <= b <= 55 for b in mode_bytes):
            raise ContractError(
                CONTRACT_BAD_TREE_SHA,
                "/tree_sha",
                f"invalid git tree mode {mode_bytes!r}",
            )
        sha_hex = sha_hex_bytes.decode("ascii", errors="replace")
        if not GIT_SHA1_RE.fullmatch(sha_hex):
            raise ContractError(
                CONTRACT_BAD_TREE_SHA,
                "/tree_sha",
                f"invalid git object sha {sha_hex!r}",
            )
        name = name_bytes.decode("utf-8", errors="surrogateescape")
        if name in exclude_set:
            continue
        canonical_mode = mode_bytes.lstrip(b"0") or b"0"
        sort_key = name_bytes + b"/" if obj_type == b"tree" else name_bytes
        tree_entries.append((sort_key, canonical_mode, name_bytes, bytes.fromhex(sha_hex)))

    if not tree_entries:
        return _EMPTY_TREE_SHA1

    return _hash_tree_entries(tree_entries).hex()
