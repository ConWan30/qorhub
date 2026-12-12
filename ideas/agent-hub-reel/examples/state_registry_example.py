"""EXAMPLE-ONLY pure functions for the ``state`` adapter. No I/O, no network, no clock."""

import hashlib

from qorhub_reel.runner import StateRefusal


def chain_tip(entries):
    """Fold a list of strings into a sha256 chain tip (toy stand-in for a log tip)."""
    h = b"\0" * 32
    for e in entries:
        h = hashlib.sha256(h + e.encode("utf-8")).digest()
    return {"count": len(entries), "tip": h.hex()}


def check_signed_flag(entry):
    """Refuse an entry that is not marked signed (toy fail-closed guard)."""
    if entry.get("signed") is not True:
        raise StateRefusal("UNSIGNED_ENTRY")
    return {"accepted": entry["id"]}


REGISTRY = {"chain_tip": chain_tip, "check_signed_flag": check_signed_flag}
