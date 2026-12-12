"""Auto-advance state machine over task files, PR state and the evidence ledger (T-0107, draft).

A pure, offline, deterministic library plus a CLI that exits. It never runs
``gh``, ``git`` or anything on the network, never starts a process, routine,
watcher or schedule, and never writes a ``CON_WORD``.
"""

from . import _deps  # noqa: F401

ADVANCE_VERSION = "0.1.0-draft"
