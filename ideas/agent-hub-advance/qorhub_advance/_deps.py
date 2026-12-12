"""Make the merged sibling packages importable (reuse, do not copy).

``qorhub_advance`` reuses ``qorhub_reel`` (ledger parse, ``merge_eligible``,
``reproduces``, the ``--out`` guard) and, through it, ``qorhub_replay``
(JCS bytes, sha256). When they are not already importable we add the sibling
directories to ``sys.path``. Nothing is installed.
"""

from __future__ import annotations

import sys
from pathlib import Path

_IDEAS = Path(__file__).resolve().parents[2]
for _d in ("agent-hub-reel", "agent-hub-checker", "agent-hub-contract"):
    _p = str(_IDEAS / _d)
    if _p not in sys.path:
        sys.path.append(_p)

import qorhub_contract  # noqa: E402,F401
import qorhub_reel  # noqa: E402,F401
import qorhub_replay  # noqa: E402,F401
