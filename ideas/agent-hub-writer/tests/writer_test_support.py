"""EXAMPLE-ONLY test harness. Not part of the runtime package."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import os
import sys
from pathlib import Path


def open_append_fd(path, *, create=False, mode=0o644):
    """Open a log fd the same way the writer does: O_RDWR|O_APPEND, plus O_BINARY when present."""
    flags = os.O_RDWR | os.O_APPEND
    if create:
        flags |= os.O_CREAT
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if create:
        return os.open(path, flags, mode)
    return os.open(path, flags)

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[3]
CHECKER_DIR = ROOT / "ideas" / "agent-hub-checker"
WRITER_DIR = ROOT / "ideas" / "agent-hub-writer"
for p in (str(CHECKER_DIR), str(WRITER_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

spec = importlib.util.spec_from_file_location("v04_examples", ROOT / "ideas" / "agent-hub-v0.4" / "check_examples.py")
ce = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ce)

from qorhub_replay.strict_json import parse_strict_json_bytes  # noqa: E402
from qorhub_write.writer import append_entry, ConfirmPinError  # noqa: E402

CANON_CREDENTIAL_ID = "EXAMPLE-CRED-w"


class ExampleProvider:
    """Test-only key provider. Seeds remain inside this test harness."""

    def key_id(self, role):
        return ce.key_id(role)

    def sign(self, role, message):
        return Ed25519PrivateKey.from_private_bytes(ce.seed(role)).sign(message)


def canonical_body(entry_type, body):
    body = copy.deepcopy(body)
    if entry_type == "trust_root":
        body["owner_credentials"][0]["credential_id"] = CANON_CREDENTIAL_ID
    if entry_type == "approval":
        body["webauthn"]["credential_id"] = CANON_CREDENTIAL_ID
    return body


def read_entries(path):
    raw = path.read_bytes()
    if not raw:
        return []
    return [parse_strict_json_bytes(x) for x in raw[:-1].split(b"\n")]


def build_chain(path, specs, provider=None):
    """Rebuild entries one at a time through the public append API."""
    provider = provider or ExampleProvider()
    attempts = {}
    head = None
    pin = None
    results = []
    for entry_type, role, lease, ts_ms, body_fn in specs:
        entries = read_entries(path) if path.exists() else []
        body = canonical_body(entry_type, body_fn(entries))
        key = (entry_type, lease)
        attempts[key] = attempts.get(key, 0) + 1
        idem = ce.idem(ce.T, entry_type, lease, attempts[key])
        if entry_type == "trust_root":
            try:
                append_entry(path, role=role, entry_type=entry_type, task_id=ce.T, body=body,
                             key_provider=provider, ts_ms=ts_ms, idempotency_key=idem,
                             lease_id=lease, allow_example_keys=True)
            except ConfirmPinError as exc:
                pin = exc.candidate_pin
            result = append_entry(path, role=role, entry_type=entry_type, task_id=ce.T, body=body,
                                  key_provider=provider, ts_ms=ts_ms, idempotency_key=idem,
                                  lease_id=lease, confirm_pin=pin, allow_example_keys=True)
        else:
            result = append_entry(path, role=role, entry_type=entry_type, task_id=ce.T, body=body,
                                  key_provider=provider, ts_ms=ts_ms, idempotency_key=idem,
                                  lease_id=lease, require_head=head, allow_example_keys=True)
        head = result["head"]
        results.append(result)
    return pin, head, results


def two_blast_specs():
    sp = ce.specs()

    def idx(entry_type, n=0):
        return [i for i, x in enumerate(sp) if x[0] == entry_type][n]

    prior = ("blast_radius", "GATE", None, 1795953110000,
             lambda E: {"commit": ce.BUILD, "base_commit": ce.BASE, "baseline_commit": ce.BASE,
                        "prev_blast_seq": None, "task_kind": "BUGFIX", "fingerprinter_version": "fp.v0.3",
                        "rule_version": "blast.v0.3", "counts": ce.counts(files_touched=1, lines_added=5),
                        "cumulative_counts": ce.counts(files_touched=1, lines_added=5), "violations": []})
    sp.insert(idx("blast_radius"), prior)
    i = idx("blast_radius", 1)
    entry_type, role, lease, ts_ms, fn = sp[i]

    def chained_body(E, fn=fn):
        body = fn(E)
        previous = ce.last(E, "blast_radius")
        cumulative = {k: body["counts"][k] + previous["body"]["cumulative_counts"][k] for k in ce.KEYS}
        return {**body, "prev_blast_seq": previous["seq"], "cumulative_counts": cumulative,
                "violations": ce.violations("BUGFIX", body["counts"], cumulative)}

    sp[i] = (entry_type, role, lease, ts_ms, chained_body)
    return sp


def first_specs(n):
    return ce.specs()[:n]


def sha256_text(text):
    return hashlib.sha256(text.encode()).hexdigest()
