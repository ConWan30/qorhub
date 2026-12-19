#!/usr/bin/env python3
"""Deterministic generator for docs/witness/vectors fixtures.

Synthetic fixtures only: fixed private-key bytes, fixed nonces and
timestamps, and deterministic Ed25519 signing, so this script emits
byte-identical files on every run. No keys from any real environment are
used; the private bytes are throwaway constants visible in this file.

Usage (from the repository root or this directory):

    python3 docs/witness/vectors/generate.py

Regenerates fixtures/*.json and keys.json in place. Run it again and
compare to confirm determinism.
"""
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")

# JCS (RFC 8785) subset covering the receipt object shape: objects, arrays,
# strings, integers, booleans and null. Keys sort by UTF-16 code unit order.
_ESC = {'"': '\\"', '\\': '\\\\', '\b': '\\b', '\f': '\\f',
        '\n': '\\n', '\r': '\\r', '\t': '\\t'}


def _esc(s):
    out = []
    for ch in s:
        if ch in _ESC:
            out.append(_ESC[ch])
        elif ord(ch) < 0x20:
            out.append('\\u%04x' % ord(ch))
        else:
            out.append(ch)
    return '"' + ''.join(out) + '"'


def jcs(v):
    if v is None:
        return 'null'
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return _esc(v)
    if isinstance(v, list):
        return '[' + ','.join(jcs(x) for x in v) + ']'
    if isinstance(v, dict):
        items = sorted(v.items(), key=lambda kv: kv[0].encode('utf-16-be'))
        return '{' + ','.join(_esc(k) + ':' + jcs(x) for k, x in items) + '}'
    raise TypeError(v)


# Throwaway constant key material; the pin key signs valid receipts.
KEY_PIN = Ed25519PrivateKey.from_private_bytes(bytes([0x11] * 32))
KEY_OTHER = Ed25519PrivateKey.from_private_bytes(bytes([0x22] * 32))


def pub_bytes(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def key_id(key):
    return hashlib.sha256(pub_bytes(key)).hexdigest()[:16]


def base_receipt(digest_len=64, algorithm="git-tree-sha256", head_len=64):
    return {
        "schema": "qor-witness/v0",
        "nonce": "a1" * 16,
        "repo": {
            "head": "ab" * (head_len // 2),
            "tree": {"algorithm": algorithm, "digest": "cd" * (digest_len // 2)},
        },
        "command": {
            "argv": ["cargo", "test", "--locked", "-p", "qorlounge-d"],
            "cwd": "/home/agent/repo",
            "exit_code": 0,
        },
        "diff": {
            "sha256": "ef" * 32,
            "files": 1,
            "added": 3,
            "deleted": 0,
            "summary": "crates/qorlounge-d/tests/room_replay.rs | 3 ++",
        },
        "witness": {"key_id": key_id(KEY_PIN)},
        "started_ms": 1781909614000,
        "finished_ms": 1781909614250,
        "witnessed_ms": 1781909614310,
    }


def sign(obj, key=KEY_PIN):
    obj = json.loads(json.dumps(obj))
    obj["sig"] = key.sign(jcs(obj).encode()).hex()
    return obj


def variant(name, mutate, sign_with=KEY_PIN):
    obj = base_receipt()
    mutate(obj)
    cases[name] = sign(obj, sign_with)


cases = {}

# --- valid receipts: every allowed algorithm at its correct length ---
cases["receipt-valid.json"] = sign(base_receipt(algorithm="git-tree-sha1", digest_len=40, head_len=40))
cases["receipt-valid-git-tree-sha256.json"] = sign(base_receipt(algorithm="git-tree-sha256", digest_len=64, head_len=64))
cases["receipt-valid-sha256-manifest.json"] = sign(base_receipt(algorithm="sha256-manifest", digest_len=64, head_len=40))

# --- swapped lengths ---
variant("receipt-sha1-digest-64.json",
        lambda o: (o["repo"]["tree"].update({"algorithm": "git-tree-sha1", "digest": "cd" * 32}),
                   o["repo"].update({"head": "ab" * 20})))
variant("receipt-sha256-digest-40.json",
        lambda o: o["repo"]["tree"].update({"algorithm": "git-tree-sha256", "digest": "cd" * 20}))

# --- unknown algorithm, malformed hex ---
variant("receipt-unknown-algorithm.json",
        lambda o: o["repo"]["tree"].update({"algorithm": "sha1", "digest": "cd" * 20}))
variant("receipt-malformed-hex-digest.json",
        lambda o: o["repo"]["tree"].update({"digest": "CD" * 32}))

# --- missing fields ---
variant("receipt-missing-sig.json", lambda o: None)
cases["receipt-missing-sig.json"].pop("sig")
variant("receipt-missing-witnessed-ms.json", lambda o: o.pop("witnessed_ms"))

# --- closed objects and type errors ---
variant("receipt-extra-field.json", lambda o: o.update({"extra": 1}))
variant("receipt-argv-empty.json", lambda o: o["command"].update({"argv": []}))
variant("receipt-argv-nonstring.json", lambda o: o["command"].update({"argv": ["cargo", 7]}))
variant("receipt-exitcode-string.json", lambda o: o["command"].update({"exit_code": "0"}))
variant("receipt-wrong-schema-version.json", lambda o: o.update({"schema": "qor-witness/v9"}))
variant("receipt-nonce-short.json", lambda o: o.update({"nonce": "a1" * 8}))
variant("receipt-summary-too-long.json", lambda o: o["diff"].update({"summary": "x" * 4097}))

# --- schema-valid but signature-bad (the distinguishing cases) ---
alt = sign(base_receipt())
alt["command"]["exit_code"] = 1  # valid int; signature no longer matches
cases["receipt-altered-exit-code.json"] = alt

other = sign(base_receipt(), KEY_OTHER)
other["witness"]["key_id"] = key_id(KEY_PIN)  # pin-shaped id, wrong signer
cases["receipt-sig-from-other-key.json"] = other

# --- malformed sig hex (post-sign rewrite) ---
bad_hex = sign(base_receipt())
bad_hex["sig"] = bad_hex["sig"][:-1] + "z"
cases["receipt-malformed-hex-sig.json"] = bad_hex

# --- report vectors ---
cases["report-recorded-valid.json"] = {
    "schema": "qor-witness-report/v0",
    "status": "RECORDED",
    "receipt_sha256": "ab" * 32,
}
cases["report-recorded-missing-sha.json"] = {
    "schema": "qor-witness-report/v0",
    "status": "RECORDED",
}
cases["report-unconfirmed-valid.json"] = {
    "schema": "qor-witness-report/v0",
    "status": "UNCONFIRMED",
    "reason": "WITNESS_TIMEOUT",
}
cases["report-unconfirmed-with-sha.json"] = {
    "schema": "qor-witness-report/v0",
    "status": "UNCONFIRMED",
    "receipt_sha256": "ab" * 32,
}
cases["report-failed-valid.json"] = {
    "schema": "qor-witness-report/v0",
    "status": "FAILED",
    "reason": "BAD_SIGNATURE",
}
cases["report-failed-missing-reason.json"] = {
    "schema": "qor-witness-report/v0",
    "status": "FAILED",
}
cases["report-bogus-status.json"] = {
    "schema": "qor-witness-report/v0",
    "status": "PARTIAL",
}
cases["report-extra-field.json"] = {
    "schema": "qor-witness-report/v0",
    "status": "FAILED",
    "reason": "SCHEMA_ERROR",
    "extra": 1,
}
cases["report-missing-status.json"] = {
    "schema": "qor-witness-report/v0",
    "receipt_sha256": "ab" * 32,
}


def main():
    os.makedirs(FIXTURES, exist_ok=True)
    for name in sorted(cases):
        path = os.path.join(FIXTURES, name)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(cases[name], f, indent=2, ensure_ascii=False)
            f.write("\n")
    keys = {
        "note": "synthetic vectors keys; matching private bytes are fixed constants in generate.py",
        "pin_pubkey_raw": pub_bytes(KEY_PIN).hex(),
        "other_pubkey_raw": pub_bytes(KEY_OTHER).hex(),
    }
    with open(os.path.join(HERE, "keys.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(keys, f, indent=2)
        f.write("\n")
    print("wrote %d fixtures + keys.json" % len(cases))


if __name__ == "__main__":
    sys.exit(main())
