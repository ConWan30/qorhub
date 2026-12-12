"""Bridge to qorhub_contract (U0) without external dependencies."""

from __future__ import annotations

import sys
from pathlib import Path


def ensure_contract_pkg() -> None:
    """Ensure ``qorhub_contract`` is importable from PYTHONPATH or sibling checkout."""
    try:
        import qorhub_contract  # noqa: F401
        return
    except ImportError:
        sibling = Path(__file__).resolve().parents[2] / "agent-hub-contract"
        if sibling.is_dir():
            s = str(sibling)
            if s not in sys.path:
                sys.path.insert(0, s)


ensure_contract_pkg()
