"""Make sibling checker and contract packages importable (reuse, do not copy).

qorhub_reel reuses ``qorhub_replay.strict_json`` (JCS bytes, sha256, strict
parser), ``qorhub_replay.crypto.ed25519_verify_runtime``, and
``qorhub_replay.checker.check_log_bytes`` from ``ideas/agent-hub-checker``.
When ``ideas/agent-hub-contract`` is present alongside ``ideas/agent-hub-reel``
it is also added to ``sys.path`` if ``qorhub_contract`` is not already
importable. Nothing is installed.
"""

from __future__ import annotations

import sys
from pathlib import Path

_IDEAS_DIR = Path(__file__).resolve().parents[2]
_CHECKER_DIR = _IDEAS_DIR / "agent-hub-checker"
_CONTRACT_DIR = _IDEAS_DIR / "agent-hub-contract"

try:  # pragma: no cover - depends on caller's PYTHONPATH
    import qorhub_replay  # noqa: F401
except ImportError:  # pragma: no cover
    if str(_CHECKER_DIR) not in sys.path:
        sys.path.insert(0, str(_CHECKER_DIR))
    import qorhub_replay  # noqa: F401

if _CONTRACT_DIR.is_dir():
    try:  # pragma: no cover - depends on caller's PYTHONPATH
        import qorhub_contract  # noqa: F401
    except ImportError:  # pragma: no cover
        if str(_CONTRACT_DIR) not in sys.path:
            sys.path.insert(0, str(_CONTRACT_DIR))
        try:
            import qorhub_contract  # noqa: F401
        except ImportError:
            pass
