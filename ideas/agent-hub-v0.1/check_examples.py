#!/usr/bin/env python3
"""Doc-side check for the QorHub v0.1 log-entry format (placeholder name).

NOT part of any qor-loop operation. Python standard library only. Example keys are
derived from public, labelled seed strings: they are test vectors, never real keys.

  python3 check_examples.py build   # regenerate examples.jsonl and approval-body.json
  python3 check_examples.py check   # validate examples + run negative tests
"""
import base64, hashlib, json, re, sys
from pathlib import Path

HERE = Path(__file__).parent
DOMAIN = b"qorhub.log.v0.1\x00"
ZERO = "0" * 64

# ---------- Ed25519 (RFC 8032 reference arithmetic, pure Python) ----------
q = 2**255 - 19; L = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, q - 2, q) % q; I = pow(2, (q - 1) // 4, q)
def _xr(y):
    x2 = (y*y - 1) * pow(d*y*y + 1, q - 2, q); x = pow(x2, (q + 3) // 8, q)
    if (x*x - x2) % q: x = x * I % q
    return q - x if x % 2 else x
By = 4 * pow(5, q - 2, q) % q; Bp = (_xr(By) % q, By, 1, _xr(By) * By % q)
def _add(P, Q):
    A = (P[1]-P[0])*(Q[1]-Q[0]) % q; B = (P[1]+P[0])*(Q[1]+Q[0]) % q
    C = 2*P[3]*Q[3]*d % q; D = 2*P[2]*Q[2] % q; E, F, G, H = B-A, D-C, D+C, B+A
    return (E*F % q, G*H % q, F*G % q, E*H % q)
def _mul(s, P):
    R = (0, 1, 1, 0)
    while s:
        if s & 1: R = _add(R, P)
        P = _add(P, P); s >>= 1
    return R
def _enc(P):
    zi = pow(P[2], q - 2, q); x = P[0]*zi % q; y = P[1]*zi % q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")
def _dec(b):
    y = int.from_bytes(b, "little"); s = y >> 255; y &= (1 << 255) - 1
    if y >= q: raise ValueError
    x = _xr(y)
    if (x*x*(d*y*y+1) - (y*y-1)) % q: raise ValueError
    if (x & 1) != s: x = q - x
    return (x, y, 1, x*y % q)
def _h(m): return int.from_bytes(hashlib.sha512(m).digest(), "little")
def _expand(seed):
    h = hashlib.sha512(seed).digest(); a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8; a |= 1 << 254; return a, h[32:]
def ed_pub(seed): return _enc(_mul(_expand(seed)[0], Bp))
def ed_sign(seed, m):
    a, pre = _expand(seed); A = _enc(_mul(a, Bp)); r = _h(pre + m) % L
    R = _enc(_mul(r, Bp)); S = (r + _h(R + A + m) * a) % L
    return R + S.to_bytes(32, "little")
def ed_verify(pub, m, sig):
    try:
        A = _dec(pub); R = _dec(sig[:32])
    except ValueError: return False
    S = int.from_bytes(sig[32:], "little")
    if S >= L: return False
    k = _h(sig[:32] + pub + m) % L
    l = _mul(S, Bp); r = _add(R, _mul(k, A))
    return _enc(l) == _enc(r)

# ---------- JCS (RFC 8785) for the float-free subset ----------
def jcs(v):
    if v is None: return "null"
    if v is True: return "true"
    if v is False: return "false"
    if isinstance(v, int):
        if abs(v) > 9007199254740991: raise ValueError("integer outside I-JSON range")
        return str(v)
    if isinstance(v, float): raise ValueError("float not allowed")
    if isinstance(v, str): return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list): return "[" + ",".join(jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        ks = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(v[k]) for k in ks) + "}"
    raise ValueError(type(v))
def jb(v): return jcs(v).encode("utf-8")
def sha(b): return hashlib.sha256(b).hexdigest()
NUM_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)')
def raw_has_float(text):
    return any(m.group(1) and re.search(r"[.eE]", m.group(1)) for m in NUM_TOKEN.finditer(text))

# ---------- tiny JSON Schema subset (enough for schema.json) ----------
SCHEMA = json.loads((HERE / "schema.json").read_text())
def _ref(r): 
    node = SCHEMA
    for part in r[2:].split("/"): node = node[part]
    return node
def validate(inst, s, path="$"):
    errs = []
    if "$ref" in s: errs += validate(inst, _ref(s["$ref"]), path)
    if "const" in s and inst != s["const"]: errs.append(f"{path}: const")
    if "enum" in s and inst not in s["enum"]: errs.append(f"{path}: enum")
    t = s.get("type")
    if t:
        ok = {"object": isinstance(inst, dict), "array": isinstance(inst, list), "string": isinstance(inst, str),
              "boolean": isinstance(inst, bool), "null": inst is None,
              "integer": isinstance(inst, int) and not isinstance(inst, bool)}[t]
        if not ok: return errs + [f"{path}: type {t}"]
    if isinstance(inst, int) and not isinstance(inst, bool):
        if "minimum" in s and inst < s["minimum"]: errs.append(f"{path}: minimum")
        if "maximum" in s and inst > s["maximum"]: errs.append(f"{path}: maximum")
    if isinstance(inst, str) and "pattern" in s and not re.search(s["pattern"], inst): errs.append(f"{path}: pattern")
    if isinstance(inst, list):
        if "maxItems" in s and len(inst) > s["maxItems"]: errs.append(f"{path}: maxItems")
        if "items" in s:
            for i, x in enumerate(inst): errs += validate(x, s["items"], f"{path}[{i}]")
    if isinstance(inst, dict):
        for k in s.get("required", []):
            if k not in inst: errs.append(f"{path}: missing {k}")
        props = s.get("properties", {})
        for k, v in inst.items():
            if k in props: errs += validate(v, props[k], f"{path}.{k}")
            elif s.get("additionalProperties") is False: errs.append(f"{path}: extra {k}")
    if "oneOf" in s:
        n = sum(1 for sub in s["oneOf"] if not validate(inst, sub, path))
        if n != 1: errs.append(f"{path}: oneOf matched {n}")
    for sub in s.get("allOf", []):
        if "if" in sub:
            if not validate(inst, sub["if"], path): errs += validate(inst, sub["then"], path)
        else: errs += validate(inst, sub, path)
    return errs

# ---------- example construction ----------
def seed(role): return hashlib.sha256(b"qorhub-v0.1-EXAMPLE-ONLY-not-a-real-key:" + role.encode()).digest()
def key_id(role): return "ed25519:" + ed_pub(seed(role)).hex()
def idem(task_id, entry_type, lease_id, attempt):
    return sha(jb([task_id, entry_type, lease_id, attempt]))
def unsigned_bytes(e): return DOMAIN + jb({k: v for k, v in e.items() if k != "sig"})
def make(prev, seq, ts, et, task, role, lease, body, attempt=1):
    e = {"schema_version": "qorhub.log.v0.1", "seq": seq, "ts_ms": ts, "entry_type": et, "task_id": task,
         "role": role, "key_id": key_id(role), "idempotency_key": idem(task, et, lease, attempt),
         "lease_id": lease, "prev_hash": sha(jb(prev)) if prev else ZERO, "body": body}
    e["sig"] = ed_sign(seed(role), unsigned_bytes(e)).hex(); return e

def build():
    pad_a = b"EXAMPLE author conclusions" + b"\x80" + bytes(4096 - 27)   # real use: random fill, not zeros
    T = "TASK-EX1"; LID = "L-00000000000000a1"; LT = "LT-00000000000000b1"
    e0 = make(None, 0, 1795950000000, "task_open", T, "MANAGER", None,
              {"repo": "example-org/example-repo", "base_commit": "1" * 40, "spend_cap_cents": 0,
               "author_role": "BUILDER-A", "title_sha256": sha(b"Add parser tests (example)"),
               "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True}})
    e1 = make(e0, 1, 1795950060000, "lease_grant", T, "BROKER", LID,
              {"lease_token_id": LT, "holder_role": "BUILDER-A", "holder_platform": "DESKTOP_APP_X",
               "expires_at_ms": 1795953660000, "heartbeat_ms": 900000, "client_mode": "POLL"})
    e2 = make(e1, 2, 1795951800000, "submit_result", T, "BUILDER-A", LID,
              {"lease_token_id": LT, "commit": "2" * 40, "padded_plaintext_sha256": sha(pad_a),
               "ciphertext_sha256": sha(b"EXAMPLE stand-in for age ciphertext bytes"), "padded_bytes": 4096})
    (HERE / "examples.jsonl").write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in (e0, e1, e2)))
    fields = {"repo": "example-org/example-repo", "commit": "2" * 40, "action": "MERGE", "spend_cap_cents": 0,
              "nonce": "c" * 32, "task_id": T, "valid_until_ms": 1795955400000}
    dig = hashlib.sha256(jb(fields)).digest()
    cdj = json.dumps({"type": "webauthn.get", "challenge": base64.urlsafe_b64encode(dig).rstrip(b"=").decode(),
                      "origin": "https://desk.example"}, separators=(",", ":")).encode()
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    appr = {"fields": fields, "fields_digest": dig.hex(),
            "webauthn": {"credential_id": "EXAMPLE", "alg": -7, "authenticator_data": "EXAMPLE",
                         "client_data_json": b64(cdj), "signature": "PLACEHOLDER"}}
    (HERE / "approval-body.json").write_text(json.dumps(appr, indent=2) + "\n")

def check_chain(lines):
    errs, prev, seen = [], None, set()
    for i, line in enumerate(lines):
        if raw_has_float(line): errs.append(f"entry {i}: float in raw JSON"); continue
        e = json.loads(line)
        errs += [f"entry {i}: {x}" for x in validate(e, SCHEMA)]
        if e.get("seq") != i: errs.append(f"entry {i}: seq")
        if e.get("prev_hash") != (sha(jb(prev)) if prev else ZERO): errs.append(f"entry {i}: prev_hash")
        if e.get("idempotency_key") in seen: errs.append(f"entry {i}: duplicate idempotency_key")
        seen.add(e.get("idempotency_key"))
        try:
            ok = ed_verify(bytes.fromhex(e["key_id"][8:]), unsigned_bytes(e), bytes.fromhex(e["sig"]))
        except Exception: ok = False
        if not ok: errs.append(f"entry {i}: signature")
        prev = e
    return errs

def check():
    lines = (HERE / "examples.jsonl").read_text().splitlines()
    results = []
    def rec(name, errs, expect):
        # expect False = must be accepted; expect "text" = must be rejected with an error containing text
        hit = [x for x in errs if expect and expect in x]
        passed = (not errs) if expect is False else bool(hit); results.append(passed)
        print(f"{'OK  ' if passed else 'FAIL'} {name}: {'rejected' if errs else 'accepted'}" + (f" ({(hit or errs)[0]})" if errs else ""))
    rec("examples chain (3 entries)", check_chain(lines), False)
    appr_text = (HERE / "approval-body.json").read_text(); a = json.loads(appr_text)
    ae = validate(a, SCHEMA["$defs"]["approval"])
    if raw_has_float(appr_text): ae.append("float")
    if a["fields_digest"] != sha(jb(a["fields"])): ae.append("fields_digest")
    cd = json.loads(base64.urlsafe_b64decode(a["webauthn"]["client_data_json"] + "=="))
    if base64.urlsafe_b64decode(cd["challenge"] + "==").hex() != a["fields_digest"]: ae.append("challenge != digest")
    rec("approval body (schema, digest, challenge binding; passkey signature NOT checked)", ae, False)
    e = [json.loads(x) for x in lines]
    m = [dict(x) for x in e]; m[1] = json.loads(json.dumps(e[1])); m[1]["body"]["expires_at_ms"] += 1
    rec("tampered field breaks signature", check_chain([json.dumps(x) for x in m]), "signature")
    rec("float 1.0 in raw JSON rejected", check_chain([lines[0], lines[1].replace('"heartbeat_ms":900000', '"heartbeat_ms":900000.0')]), "float")
    rec("dropped entry breaks chain", check_chain([lines[0], lines[2]]), "prev_hash")
    m2 = json.loads(lines[2]); m2["body"]["padded_bytes"] = 4000
    rec("unpadded submit fails schema", validate(m2, SCHEMA), "padded_bytes")
    m3 = json.loads(lines[1]); m3["body"]["note"] = "LGTM"
    rec("extra prose field fails schema", validate(m3, SCHEMA), "extra note")
    d1 = json.loads(lines[1]); d1["idempotency_key"] = e[0]["idempotency_key"]; d1.pop("sig")
    d1["sig"] = ed_sign(seed(d1["role"]), unsigned_bytes(d1)).hex()
    rec("duplicate idempotency_key rejected (re-signed, chain intact)", check_chain([lines[0], json.dumps(d1)]), "duplicate idempotency_key")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        for x in e: Ed25519PublicKey.from_public_bytes(bytes.fromhex(x["key_id"][8:])).verify(bytes.fromhex(x["sig"]), unsigned_bytes(x))
        rec("cross-check signatures with an independent Ed25519 library (if present)", [], False)
    except ImportError: print("SKIP independent Ed25519 cross-check (library not present)")
    print(f"{sum(results)}/{len(results)} checks behaved as expected")
    return all(results)

if __name__ == "__main__":
    if sys.argv[1:] == ["build"]: build()
    sys.exit(0 if check() else 1)
