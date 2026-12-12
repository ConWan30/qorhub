"""``--out`` guard (same contract as ``qorhub_loop.loop.validate_empty_out_dir``).

Differences on purpose: any symlink or Windows junction at ``--out`` is
refused, whether it dangles or not, and nothing is created in that case.
"""

from __future__ import annotations

import os
from pathlib import Path


def _is_junction(path: Path) -> bool:
    isj = getattr(os.path, "isjunction", None)  # Python 3.12+
    if isj is not None:
        try:
            return bool(isj(path))
        except OSError:
            return False
    return False


def validate_empty_out_dir(out_dir, *, create: bool = True) -> Path:
    """Refuse (ValueError, zero writes) unless out_dir is missing or an empty real directory."""
    path = Path(out_dir)
    if os.path.islink(path) or _is_junction(path):
        if not path.exists():
            raise ValueError(f"--out exists as a dangling link: {path}")
        raise ValueError(f"--out is a symlink or junction: {path}")
    if os.path.lexists(path):
        if not path.is_dir():
            raise ValueError(f"--out exists and is not a directory: {path}")
        if any(path.iterdir()):
            raise ValueError(f"--out must be an empty directory: {path}")
    elif create:
        parent = path.parent
        if os.path.islink(parent) and not parent.exists():
            raise ValueError(f"--out parent is a dangling link: {parent}")
        path.mkdir(parents=True, exist_ok=False)
    return path
