"""``reproduces(author, reproducer, pins)``: pure comparison of two reel manifests.

``pins`` (a dict):

* ``head_sha`` (required): the exact head under review.
* ``script_sha256``: the hash pinned in the task file. Missing or null means
  the script was never pinned (``REEL_SCRIPT_UNPINNED``).
* ``declares_guard``: whether the pinned script declares a guard. Missing
  means ``True`` (fail closed: a refusal step is required).
* ``tree_sha`` (optional): if present, both manifests must carry it.
* ``trusted_key_ids`` (optional): if present, each manifest's ``sig.key_id``
  must be in it, else ``REEL_BAD_SIG``. Without it a valid signature shows
  only that the key named in the manifest signed it.

Order: a reel at any other head is rejected with ``REEL_HEAD_MISMATCH`` alone,
before anything else is compared. Other codes are returned together, in the
fixed order of ``REJECT_CODES``.
"""

from __future__ import annotations

from .canon import HEX64_RE, SchemaError, strict_load
from .manifest import outcome_matches, validate_manifest, verify_manifest_sig

REJECT_CODES = (
    "REEL_HEAD_MISMATCH", "REEL_TREE_MISMATCH", "REEL_SCRIPT_UNPINNED", "REEL_SCRIPT_CHANGED",
    "REEL_STEP_DIVERGED", "REEL_NO_REFUSAL_STEP", "REEL_SELF_REPRODUCED", "REEL_BAD_SIG",
    "REEL_DIRTY_TREE", "REEL_NETWORK_SEEN", "REEL_SCHEMA", "REEL_ORDER",
)


def _as_obj(m):
    if isinstance(m, (bytes, bytearray)):
        return strict_load(bytes(m), "REEL_SCHEMA")
    return m


def reproduces_detail(author, reproducer, pins) -> dict:
    """Full comparison report. ``ok`` and ``reject_codes`` match ``reproduces``."""
    codes = set()
    diverged = []
    detail = {"ok": False, "reject_codes": [], "diverged_seqs": diverged, "notes": []}
    if not isinstance(pins, dict) or not isinstance(pins.get("head_sha"), str):
        detail["reject_codes"] = ["REEL_SCHEMA"]
        detail["notes"].append("pins.head_sha is required")
        return detail
    try:
        a, b = _as_obj(author), _as_obj(reproducer)
    except SchemaError:
        detail["reject_codes"] = ["REEL_SCHEMA"]
        return detail
    # 1. Head first, from the raw objects, before any other comparison.
    head = pins["head_sha"]
    if not (isinstance(a, dict) and isinstance(b, dict)) or a.get("head_sha") != head or b.get("head_sha") != head:
        if isinstance(a, dict) and isinstance(b, dict):
            detail["reject_codes"] = ["REEL_HEAD_MISMATCH"]
        else:
            detail["reject_codes"] = ["REEL_SCHEMA"]
        return detail
    # 2. Strict schema for both.
    try:
        validate_manifest(a)
        validate_manifest(b)
    except SchemaError as exc:
        detail["reject_codes"] = ["REEL_SCHEMA"]
        detail["notes"].append(str(exc))
        return detail
    # 3. Everything else.
    if a["tree_sha"] != b["tree_sha"] or ("tree_sha" in pins and pins["tree_sha"] != a["tree_sha"]):
        codes.add("REEL_TREE_MISMATCH")
    if a["tree_sha"] == "UNKNOWN" or b["tree_sha"] == "UNKNOWN":
        codes.add("REEL_TREE_MISMATCH")
    pinned = pins.get("script_sha256")
    if pinned is None:
        codes.add("REEL_SCRIPT_UNPINNED")
    elif not isinstance(pinned, str) or not HEX64_RE.fullmatch(pinned):
        codes.add("REEL_SCRIPT_UNPINNED")
        detail["notes"].append("pins.script_sha256 is not 64 lowercase hex")
    elif a["script_sha256"] != pinned or b["script_sha256"] != pinned:
        codes.add("REEL_SCRIPT_CHANGED")
    if a["script_id"] != b["script_id"] or a["adapter"] != b["adapter"]:
        codes.add("REEL_SCRIPT_CHANGED")
    sa, sb = a["steps"], b["steps"]
    for m in (a, b):
        if [s["seq"] for s in m["steps"]] != list(range(len(m["steps"]))):
            codes.add("REEL_ORDER")
    if [(s["step_id"], s["expect"]) for s in sa] != [(s["step_id"], s["expect"]) for s in sb]:
        codes.add("REEL_ORDER")
    for x, y in zip(sa, sb):
        if x["obs_sha256"] != y["obs_sha256"] or x["outcome"] != y["outcome"]:
            diverged.append(x["seq"])
        elif not outcome_matches(x["expect"], x["outcome"]):
            diverged.append(x["seq"])
            detail["notes"].append(f"seq {x['seq']}: outcome {x['outcome']} does not meet expect {x['expect']}")
    if len(sa) != len(sb):
        diverged.extend(range(min(len(sa), len(sb)), max(len(sa), len(sb))))
    if diverged:
        codes.add("REEL_STEP_DIVERGED")
    guard = pins.get("declares_guard", True)
    if guard is not False and (a["coverage"]["refuse_steps"] < 1 or b["coverage"]["refuse_steps"] < 1):
        codes.add("REEL_NO_REFUSAL_STEP")
    if a["runner"]["role"] != "AUTHOR" or b["runner"]["role"] != "REPRODUCER":
        codes.add("REEL_ORDER")
        detail["notes"].append("author must have role AUTHOR and reproducer role REPRODUCER")
    if a["runner"]["agent"] == b["runner"]["agent"] or a["sig"]["key_id"] == b["sig"]["key_id"]:
        codes.add("REEL_SELF_REPRODUCED")
    trusted = pins.get("trusted_key_ids")
    for m in (a, b):
        if not verify_manifest_sig(m):
            codes.add("REEL_BAD_SIG")
        if trusted is not None and m["sig"]["key_id"] not in trusted:
            codes.add("REEL_BAD_SIG")
            detail["notes"].append("signing key is not in pins.trusted_key_ids")
        if m["runner"]["clean_tree"] is not True:
            codes.add("REEL_DIRTY_TREE")
        if m["runner"]["network"] != "NONE":
            codes.add("REEL_NETWORK_SEEN")
    detail["reject_codes"] = [c for c in REJECT_CODES if c in codes]
    detail["ok"] = not codes
    detail["diverged_seqs"] = sorted(set(diverged))
    return detail


def reproduces(author, reproducer, pins) -> tuple[bool, list[str]]:
    """Pure function: (ok, reject_codes)."""
    d = reproduces_detail(author, reproducer, pins)
    return d["ok"], list(d["reject_codes"])
