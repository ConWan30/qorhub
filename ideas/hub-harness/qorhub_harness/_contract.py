"""Bootstrap import access to the sibling qorhub_contract package (U0)."""

from __future__ import annotations

from pathlib import Path
import sys


def ensure_qorhub_contract() -> None:
    """Ensure qorhub_contract is importable from PYTHONPATH or sibling checkout."""
    try:
        import qorhub_contract  # noqa: F401
        return
    except ImportError:
        pass

    sibling = Path(__file__).resolve().parents[2] / "agent-hub-contract"
    if sibling.is_dir() and str(sibling) not in sys.path:
        sys.path.insert(0, str(sibling))
    import qorhub_contract  # noqa: F401


ensure_qorhub_contract()
