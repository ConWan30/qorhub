#!/usr/bin/env python3
"""Witness receipt/report validation-vector runner (offline, deterministic).

Validates every fixture in fixtures/ against the JSON Schemas and asserts
the expected outcome in expected.json, including the expected rejection
reason and path for each negative case. Signature expectations are checked
with Ed25519 over the JCS (RFC 8785) canonicalization of the object with
its `sig` member removed, against the synthetic pin public key in keys.json.

The schema is loaded from --schema-dir, defaulting to ../schema relative to
this file (the in-tree location once the schema is merged). While the
schema change is still a pending PR, point this runner at a read-only
checkout of that PR's docs/witness/schema/ directory — the pending PR is
never vendored into these vectors.

Dependencies: python3 + the already-installed `jsonschema` and
`cryptography` packages. No network, no writes outside this folder's inputs.

Exit code: 0 when every case matches its expectation; 1 otherwise; 2 on
setup errors (missing schema file, missing fixture, bad manifest).
"""
import argparse
import hashlib
import json
import os
import sys

try:
    import jsonschema
except ImportError:
    sys.exit("run.py needs the `jsonschema` package (already available on the review box)")
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

HERE = os.path.dirname(os.path.abspath(__file__))

# JCS (RFC 8785) subset covering the receipt object shape.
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


def signature_ok(obj, pin_pubkey_raw):
    if not HAVE_CRYPTO:
        raise RuntimeError("signature cases need the `cryptography` package")
    obj = dict(obj)
    sig_hex = obj.pop("sig")
    try:
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if len(sig) != 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin_pubkey_raw)).verify(
            sig, jcs(obj).encode())
        return True
    except InvalidSignature:
        return False


def main():
    ap = argparse.ArgumentParser(description="witness vectors runner")
    ap.add_argument("--schema-dir", default=os.path.join(HERE, "..", "schema"))
    ap.add_argument("--fixtures", default=os.path.join(HERE, "fixtures"))
    ap.add_argument("--expect", default=os.path.join(HERE, "expected.json"))
    ap.add_argument("--keys", default=os.path.join(HERE, "keys.json"))
    ap.add_argument("--compat-example", default=None,
                    help="optional external receipt instance checked against the receipt schema (expect: schema accepts)")
    args = ap.parse_args()

    manifest = json.load(open(args.expect, encoding="utf-8"))
    keys = json.load(open(args.keys, encoding="utf-8"))
    pin = keys["pin_pubkey_raw"]

    schemas = {}
    for kind, fname in manifest["schema_files"].items():
        path = os.path.join(args.schema_dir, fname)
        if not os.path.isfile(path):
            print("FAIL :: schema file missing: %s" % path)
            return 2
        schema = json.load(open(path, encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(schema)
        schemas[kind] = jsonschema.Draft202012Validator(schema)

    import importlib.metadata
    print("schemas: %s  jsonschema=%s" % (
        os.path.abspath(args.schema_dir), importlib.metadata.version("jsonschema")))

    failures = 0
    for case in manifest["cases"]:
        name, kind = case["file"], case["kind"]
        path = os.path.join(args.fixtures, name)
        if not os.path.isfile(path):
            print("FAIL %s :: fixture missing" % name)
            failures += 1
            continue
        obj = json.load(open(path, encoding="utf-8"))
        errors = list(schemas[kind].iter_errors(obj))

        problems = []
        if case["expect"] == "accept":
            if errors:
                problems.append("schema reject: " + "; ".join(
                    "%s at %s" % (e.validator, e.json_path) for e in errors[:3]))
        elif case["expect"] == "reject":
            want_reason, want_path = case["reason"], case["path"]
            if not errors:
                problems.append("schema accepted; expected %s at %s" % (want_reason, want_path))
            elif not any(e.validator == want_reason and e.json_path == want_path
                         for e in errors):
                problems.append("expected %s at %s; got %s" % (
                    want_reason, want_path,
                    "; ".join("%s at %s" % (e.validator, e.json_path) for e in errors[:3])))
        else:
            problems.append("bad manifest expect value: %r" % case["expect"])

        sig_expect = case.get("signature")
        if sig_expect and kind == "receipt" and not errors:
            got = signature_ok(obj, pin)
            want = sig_expect == "ok"
            if got != want:
                problems.append("signature expected %s, got %s" % (sig_expect, "ok" if got else "bad"))
        elif sig_expect and errors:
            problems.append("signature case is not schema-valid")

        if problems:
            failures += 1
            print("FAIL %s :: %s" % (name, " | ".join(problems)))
        else:
            detail = case["expect"]
            if sig_expect:
                detail += " + sig_" + sig_expect
            print("PASS %s :: %s" % (name, detail))

    if args.compat_example:
        obj = json.load(open(args.compat_example, encoding="utf-8"))
        errors = list(schemas["receipt"].iter_errors(obj))
        if errors:
            failures += 1
            print("FAIL compat :: %s rejected: %s" % (
                args.compat_example,
                "; ".join("%s at %s" % (e.validator, e.json_path) for e in errors[:3])))
        else:
            print("PASS compat :: %s schema-accepted (signature not checked: pin key unknown)" % args.compat_example)

    total = len(manifest["cases"]) + (1 if args.compat_example else 0)
    print("summary: %d/%d cases as expected" % (total - failures, total))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
