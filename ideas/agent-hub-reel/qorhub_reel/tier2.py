"""Tier 2 (PNG, "looks"): informational only. Never decides pass or fail.

``phash64`` is a simple 64-bit difference hash over a caller-supplied grayscale
9x8 grid (8 rows of 9 values 0..255, or 72 raw bytes). No imaging library is
used or needed. The caller is responsible for producing the grid.

Tolerance: default ``0``. A non-zero tolerance is read only from a two-host
calibration file. No such file exists yet, so the report says
``tier2_tolerance: UNMEASURED`` and the tolerance stays ``0``.
"""

from __future__ import annotations

import os

from .canon import SchemaError, is_int, require_exact_keys, strict_load

CALIBRATION_SCHEMA = "qorhub.reel.tier2-calibration.v0"


def _grid_rows(grid):
    if isinstance(grid, (bytes, bytearray)):
        if len(grid) != 72:
            raise ValueError("raw grid must be exactly 72 bytes (9 wide x 8 high)")
        return [list(grid[r * 9:(r + 1) * 9]) for r in range(8)]
    if not isinstance(grid, (list, tuple)) or len(grid) != 8:
        raise ValueError("grid must have 8 rows")
    rows = []
    for row in grid:
        if not isinstance(row, (list, tuple)) or len(row) != 9:
            raise ValueError("each row must have 9 values")
        for v in row:
            if not is_int(v) or not 0 <= v <= 255:
                raise ValueError("grid values must be integers 0..255")
        rows.append(list(row))
    return rows


def phash64(grid) -> str:
    """Difference hash: bit = left > right for each of 8 adjacent pairs in 8 rows."""
    bits = 0
    for row in _grid_rows(grid):
        for x in range(8):
            bits = (bits << 1) | (1 if row[x] > row[x + 1] else 0)
    return f"{bits:016x}"


def hamming64(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def load_tolerance(calibration_path: str | os.PathLike | None) -> tuple[int, str]:
    """Return (tolerance, status). No file -> (0, 'UNMEASURED'). Never invents a value."""
    if calibration_path is None or not os.path.isfile(calibration_path):
        return 0, "UNMEASURED"
    with open(calibration_path, "rb") as fh:
        cal = strict_load(fh.read(), "TIER2_CALIBRATION")
    require_exact_keys(cal, {"schema", "tolerance", "hosts", "script_sha256"}, set(), "", "TIER2_CALIBRATION")
    if cal["schema"] != CALIBRATION_SCHEMA:
        raise SchemaError("TIER2_CALIBRATION", "/schema", "wrong schema")
    hosts = cal["hosts"]
    if not isinstance(hosts, list) or len(hosts) < 2 or len(set(map(str, hosts))) < 2:
        raise SchemaError("TIER2_CALIBRATION", "/hosts", "calibration needs two distinct hosts")
    tol = cal["tolerance"]
    if not is_int(tol) or not 0 <= tol <= 64:
        raise SchemaError("TIER2_CALIBRATION", "/tolerance", "tolerance must be an integer 0..64")
    return tol, "CALIBRATED"


def compare_tier2(author_steps, reproducer_steps, calibration_path=None) -> dict:
    """Informational per-step PNG comparison. Does not affect ``reproduces``."""
    tol, status = load_tolerance(calibration_path)
    rows = []
    for a, b in zip(author_steps, reproducer_steps):
        fa, fb = a.get("frame"), b.get("frame")
        if not fa or not fb or fa.get("kind") != "png" or fb.get("kind") != "png":
            continue
        if fa.get("phash64") is None or fb.get("phash64") is None:
            rows.append({"seq": a["seq"], "hamming": "UNMEASURED", "within_tolerance": "UNMEASURED",
                         "sha256_equal": fa.get("sha256") == fb.get("sha256")})
            continue
        d = hamming64(fa["phash64"], fb["phash64"])
        rows.append({"seq": a["seq"], "hamming": d, "within_tolerance": d <= tol,
                     "sha256_equal": fa.get("sha256") == fb.get("sha256")})
    return {"tier": 2, "decides": False, "tolerance": tol, "tier2_tolerance": status, "steps": rows}
