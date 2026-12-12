"""Pure-Python read-only Git HEAD and commit lookup (zero subprocess, zero network).

Supports standard ``.git/`` directories, worktree ``gitdir:`` files (with ``commondir``),
``packed-refs``, loose objects, and pack v1/v2 ``.idx``/``.pack`` files.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import zlib
from pathlib import Path

_HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")


def is_placeholder_sha(sha: object) -> bool:
    """Return True if ``sha`` is not a 40-hex lowercase string or is 40 repeated hex digits."""
    if not isinstance(sha, str) or not _HEX40_RE.fullmatch(sha):
        return True
    return len(set(sha)) == 1


def _resolve_git_dirs(repo_root: str | Path) -> tuple[Path, Path, list[Path]]:
    """Return ``(git_dir, common_dir, object_dirs)`` for ``repo_root``."""
    root = Path(repo_root)
    if not root.exists() or not root.is_dir():
        raise ValueError(f"git repo does not exist or is not a directory: {root}")
    dot_git = root / ".git"
    if dot_git.is_dir():
        git_dir = dot_git
    elif dot_git.is_file():
        text = dot_git.read_text(encoding="utf-8", errors="replace").strip()
        if not text.startswith("gitdir:"):
            raise ValueError(f"invalid .git file in {root}")
        target = Path(text.split(":", 1)[1].strip())
        git_dir = target if target.is_absolute() else (root / target).resolve()
    elif (root / "HEAD").is_file() and (root / "objects").is_dir():
        git_dir = root
    else:
        raise ValueError(f"not a git repository: {root}")

    if not git_dir.is_dir():
        raise ValueError(f"gitdir does not exist: {git_dir}")

    common_dir = git_dir
    commondir_file = git_dir / "commondir"
    if commondir_file.is_file():
        rel = commondir_file.read_text(encoding="utf-8", errors="replace").strip()
        cand = Path(rel)
        common_dir = cand if cand.is_absolute() else (git_dir / cand).resolve()

    obj_dirs: list[Path] = []
    primary_objs = common_dir / "objects"
    if primary_objs.is_dir():
        obj_dirs.append(primary_objs)
    alt_file = primary_objs / "info" / "alternates"
    if alt_file.is_file():
        for line in alt_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            alt = Path(line)
            alt_path = alt if alt.is_absolute() else (primary_objs / alt).resolve()
            if alt_path.is_dir() and alt_path not in obj_dirs:
                obj_dirs.append(alt_path)
    return git_dir, common_dir, obj_dirs


def _resolve_ref(git_dir: Path, common_dir: Path, ref_name: str) -> str | None:
    if (
        not ref_name
        or ref_name.startswith("/")
        or "\\" in ref_name
        or ":" in ref_name
        or ".." in Path(ref_name).parts
    ):
        return None
    for base in (git_dir, common_dir):
        ref_file = base / ref_name
        if ref_file.is_file():
            val = ref_file.read_text(encoding="utf-8", errors="replace").strip()
            if val.startswith("ref: "):
                return _resolve_ref(git_dir, common_dir, val[5:].strip())
            return val
    packed = common_dir / "packed-refs"
    if packed.is_file():
        for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line or line.startswith("#") or line.startswith("^"):
                continue
            parts = line.split(" ", 1)
            if len(parts) == 2 and parts[1].strip() == ref_name:
                return parts[0].strip()
    return None


def _read_pack_offset(idx_path: Path, digest_bytes: bytes) -> int | None:
    """Look up ``digest_bytes`` (20 bytes) in a Git pack ``.idx`` file and return pack offset."""
    data = idx_path.read_bytes()
    if len(data) < 1032:
        return None
    first_byte = digest_bytes[0]
    if data[:8] == b"\xfftOc\x00\x00\x00\x02":
        fanout_off = 8
        total = struct.unpack(">I", data[fanout_off + 255 * 4 : fanout_off + 256 * 4])[0]
        start = 0 if first_byte == 0 else struct.unpack(
            ">I", data[fanout_off + (first_byte - 1) * 4 : fanout_off + first_byte * 4]
        )[0]
        end = struct.unpack(
            ">I", data[fanout_off + first_byte * 4 : fanout_off + (first_byte + 1) * 4]
        )[0]
        names_off = fanout_off + 256 * 4
        lo, hi = start, end
        found_idx = -1
        while lo < hi:
            mid = (lo + hi) // 2
            cur = data[names_off + mid * 20 : names_off + (mid + 1) * 20]
            if cur == digest_bytes:
                found_idx = mid
                break
            if cur < digest_bytes:
                lo = mid + 1
            else:
                hi = mid
        if found_idx < 0:
            return None
        off32_table = names_off + total * 20 + total * 4
        raw_off = struct.unpack(">I", data[off32_table + found_idx * 4 : off32_table + (found_idx + 1) * 4])[0]
        if raw_off & 0x80000000:
            large_idx = raw_off & 0x7FFFFFFF
            off64_table = off32_table + total * 4
            return struct.unpack(">Q", data[off64_table + large_idx * 8 : off64_table + (large_idx + 1) * 8])[0]
        return raw_off
    # Pack index v1
    total = struct.unpack(">I", data[255 * 4 : 256 * 4])[0]
    start = 0 if first_byte == 0 else struct.unpack(">I", data[(first_byte - 1) * 4 : first_byte * 4])[0]
    end = struct.unpack(">I", data[first_byte * 4 : (first_byte + 1) * 4])[0]
    entries_off = 256 * 4
    lo, hi = start, end
    while lo < hi:
        mid = (lo + hi) // 2
        rec_off = entries_off + mid * 24
        if rec_off + 24 > len(data):
            return None
        cur = data[rec_off + 4 : rec_off + 24]
        if cur == digest_bytes:
            return struct.unpack(">I", data[rec_off : rec_off + 4])[0]
        if cur < digest_bytes:
            lo = mid + 1
        else:
            hi = mid
    return None


def _pack_object_is_commit(pack_path: Path, offset: int, obj_dirs: list[Path], _depth: int = 0) -> bool:
    if _depth > 16 or not pack_path.is_file():
        return False
    with open(pack_path, "rb") as fh:
        fh.seek(offset)
        first = fh.read(1)
        if not first:
            return False
        b = first[0]
        obj_type = (b >> 4) & 0x7
        while b & 0x80:
            nxt = fh.read(1)
            if not nxt:
                return False
            b = nxt[0]
        if obj_type == 1:  # OBJ_COMMIT
            return True
        if obj_type in (2, 3, 4):  # TREE, BLOB, TAG
            return False
        if obj_type == 6:  # OBJ_OFS_DELTA
            c = fh.read(1)
            if not c:
                return False
            val = c[0] & 0x7F
            while c[0] & 0x80:
                c = fh.read(1)
                if not c:
                    return False
                val = ((val + 1) << 7) | (c[0] & 0x7F)
            return _pack_object_is_commit(pack_path, offset - val, obj_dirs, _depth + 1)
        if obj_type == 7:  # OBJ_REF_DELTA
            base_sha = fh.read(20).hex()
            if len(base_sha) != 40:
                return False
            return _commit_in_obj_dirs(obj_dirs, base_sha, _depth + 1)
    return False


def _commit_in_obj_dirs(obj_dirs: list[Path], commit_sha: str, _depth: int = 0) -> bool:
    if _depth > 16:
        return False
    digest_bytes = bytes.fromhex(commit_sha)
    for obj_dir in obj_dirs:
        loose = obj_dir / commit_sha[:2] / commit_sha[2:]
        if loose.is_file():
            try:
                raw = zlib.decompress(loose.read_bytes())
            except zlib.error:
                return False
            header, sep, body = raw.partition(b"\x00")
            if not sep or not header.startswith(b"commit "):
                return False
            if header != f"commit {len(body)}".encode("ascii"):
                return False
            return hashlib.sha1(raw).digest() == digest_bytes
        pack_dir = obj_dir / "pack"
        if pack_dir.is_dir():
            for idx_path in sorted(pack_dir.glob("*.idx")):
                offset = _read_pack_offset(idx_path, digest_bytes)
                if offset is not None:
                    pack_path = idx_path.with_suffix(".pack")
                    if _pack_object_is_commit(pack_path, offset, obj_dirs, _depth):
                        return True
                    return False
    return False


def commit_exists_in_repo(repo_root: str | Path, commit_sha: str) -> bool:
    """Return True iff ``commit_sha`` is a non-placeholder 40-hex commit object in ``repo_root``."""
    if is_placeholder_sha(commit_sha):
        return False
    _, _, obj_dirs = _resolve_git_dirs(repo_root)
    return _commit_in_obj_dirs(obj_dirs, commit_sha)


def read_git_ref(repo_root: str | Path, ref_name: str = "HEAD") -> str:
    """Resolve and verify a Git ref (default ``HEAD``) to a real commit SHA-1 in ``repo_root``."""
    if not isinstance(ref_name, str) or not ref_name.strip():
        raise ValueError("git ref name must be non-empty")
    ref_name = ref_name.strip()
    git_dir, common_dir, obj_dirs = _resolve_git_dirs(repo_root)
    if ref_name == "HEAD":
        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            raise ValueError(f"git HEAD missing in {git_dir}")
        head_text = head_file.read_text(encoding="utf-8", errors="replace").strip()
        if head_text.startswith("ref: "):
            resolved = _resolve_ref(git_dir, common_dir, head_text[5:].strip())
        else:
            resolved = head_text
    else:
        resolved = _resolve_ref(git_dir, common_dir, ref_name)
        if resolved is None and "/" not in ref_name:
            resolved = _resolve_ref(git_dir, common_dir, f"refs/heads/{ref_name}")
    if not resolved or is_placeholder_sha(resolved):
        raise ValueError(f"git ref {ref_name!r} is missing or a placeholder head: {resolved!r}")
    if not _commit_in_obj_dirs(obj_dirs, resolved):
        raise ValueError(f"git ref {ref_name!r} commit {resolved} not found in {repo_root}")
    return resolved


def read_git_head(repo_root: str | Path) -> str:
    """Resolve and verify the real Git ``HEAD`` commit SHA-1 in ``repo_root``."""
    return read_git_ref(repo_root, "HEAD")
