"""Preview identity without hosting.

``preview_id(tree_files) = sha256`` of the sorted list of
``"<path>\\0<sha256(file bytes)>"`` lines. Lines are sorted by their UTF-8 path
bytes and each line ends with ``\\n``. Paths use ``/`` and are relative.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from .canon import sha256_hex


def _norm_path(p: str) -> str:
    if not isinstance(p, str) or not p:
        raise ValueError("path must be a non-empty string")
    q = p.replace("\\", "/")
    parts = q.split("/")
    if q.startswith("/") or any(part in ("", ".", "..") for part in parts) or "\0" in q or (len(q) > 1 and q[1] == ":"):
        raise ValueError(f"path must be relative and clean: {p!r}")
    return q


def preview_id(tree_files) -> str:
    """tree_files: mapping or iterable of (relative path, file bytes). Pure function."""
    items = tree_files.items() if hasattr(tree_files, "items") else tree_files
    lines = {}
    for path, data in items:
        q = _norm_path(path)
        if q in lines:
            raise ValueError(f"duplicate path: {q!r}")
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("file contents must be bytes")
        lines[q] = q.encode("utf-8") + b"\0" + sha256_hex(bytes(data)).encode("ascii") + b"\n"
    if not lines:
        raise ValueError("preview needs at least one file")
    h = hashlib.sha256()
    for q in sorted(lines, key=lambda s: s.encode("utf-8")):
        h.update(lines[q])
    return h.hexdigest()


def collect_tree(root: str | os.PathLike, files=None) -> dict:
    """Read files under root (all regular files, or the listed ones). Refuses symlinks."""
    root = Path(root)
    out = {}
    if files is None:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d != ".git" and d != "__pycache__")
            for fn in filenames:
                full = Path(dirpath) / fn
                rel = full.relative_to(root).as_posix()
                files_rel = rel
                if full.is_symlink():
                    raise ValueError(f"symlink in preview tree: {files_rel}")
                out[files_rel] = full.read_bytes()
    else:
        for rel in files:
            q = _norm_path(rel)
            full = root / q
            if full.is_symlink() or not full.is_file():
                raise ValueError(f"not a regular file: {q}")
            out[q] = full.read_bytes()
    return out
