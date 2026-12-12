#!/usr/bin/env python3
"""Doc-side check for the QorHub v0.4 log-entry format (v4.4 fixes after AG-MAIN's review) (placeholder name).

NOT part of any qor-loop operation. Python standard library only. Example keys are
derived from public, labelled seed strings: they are test vectors, never real keys.

  python3 check_examples.py build   # regenerate examples.jsonl and approval-body.json
  python3 check_examples.py check   # validate examples + run negative tests
"""
import base64, hashlib, json, re, sys
from pathlib import Path

HERE = Path(__file__).parent
DOMAIN = b"qorhub.log.v0.4\x00"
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
def seed(role): return hashlib.sha256(b"qorhub-v0.4-EXAMPLE-ONLY-not-a-real-key:" + role.encode()).digest()
def key_id(role): return "ed25519:" + ed_pub(seed(role)).hex()
def idem(task_id, entry_type, lease_id, attempt):
    return sha(jb([task_id, entry_type, lease_id, attempt]))
def unsigned_bytes(e): return DOMAIN + jb({k: v for k, v in e.items() if k != "sig"})
def make(prev, seq, ts, et, task, role, lease, body, attempt=1):
    e = {"schema_version": "qorhub.log.v0.4", "seq": seq, "ts_ms": ts, "entry_type": et, "task_id": task,
         "role": role, "key_id": key_id(role), "idempotency_key": idem(task, et, lease, attempt),
         "lease_id": lease, "prev_hash": sha(jb(prev)) if prev else ZERO, "body": body}
    e["sig"] = ed_sign(seed(role), unsigned_bytes(e)).hex(); return e




SUITE = b"EXAMPLE sealed suite bundle v0.4" + b"\x80" + bytes(3 * 4096 - 33)   # real use: random fill
SUITE2 = b"EXAMPLE re-sealed suite v0.4" + b"\x80" + bytes(3 * 4096 - 29)
T = "TASK-EX4"; BASE = "1" * 40; BUILD = "3" * 40; BUILD2 = "5" * 40; REF = "refs/heads/main"
RP = "desk.example"; ORIGIN = "https://desk.example"
ROLES = [("BROKER", "BROKER", "HUB"), ("GATE", "GATE", "HUB"), ("RUNNER", "RUNNER", "HUB"), ("MANAGER", "MANAGER", "VENDOR_M"),
         ("SPEC-A", "TEST_AUTHOR", "VENDOR_A"), ("BUILDER-B", "BUILDER", "VENDOR_B"), ("BUILDER-E", "BUILDER", "VENDOR_E"),
         ("REVIEWER-C", "REVIEWER", "VENDOR_C"), ("REVIEWER-A", "REVIEWER", "VENDOR_A"), ("ARBITER-D", "ARBITER", "VENDOR_D")]
ALLOWED = {"trust_root": {"BROKER"}, "task_open": {"MANAGER"}, "tests_sealed": {"TEST_AUTHOR"}, "tests_run": {"RUNNER"},
           "lease_grant": {"BROKER"}, "lease_expire": {"BROKER"}, "lease_reclaim": {"BROKER"}, "tests_reveal": {"BROKER"},
           "reveal": {"BROKER"}, "approval": {"BROKER"}, "advance": {"BROKER"}, "failure_disclosure": {"BROKER"},
           "check_in": {"BUILDER", "REVIEWER"}, "build_commit": {"BUILDER"}, "submit_result": {"BUILDER"},
           "review_commit": {"REVIEWER"}, "adequacy_review": {"REVIEWER"}, "test_contest": {"BUILDER", "REVIEWER"},
           "contest_ruling": {"ARBITER"}, "blast_radius": {"GATE"}, "gate_decision": {"GATE"}, "honesty_score": {"GATE"},
           "tripwire": {"BROKER", "GATE", "RUNNER", "MANAGER", "TEST_AUTHOR", "BUILDER", "REVIEWER", "ARBITER"}}
LEASED = {"check_in", "build_commit", "submit_result", "review_commit"}
KEYS = ["files_touched", "lines_added", "lines_removed", "deps_added", "deps_removed", "network_sinks_added", "exec_sinks_added",
        "dynamic_dispatch_added", "wall_clock_reads_added", "test_files_touched", "test_assertions_removed", "protected_paths_hit",
        "ci_config_touched", "files_unparsed"]
def counts(**kw):
    c = {k: 0 for k in KEYS}; c.update(kw); return c
BASE_POLICY = {"protected_paths_hit": "PROTECTED_PATH", "ci_config_touched": "CI_CONFIG_TOUCHED",
               "test_assertions_removed": "ASSERTIONS_REMOVED", "files_unparsed": "UNPARSED_FILES"}
EXEMPT = {"TESTS": {"test_assertions_removed"}}
KIND_POLICY = {"BUGFIX": {"deps_added": "DEPS_ADDED_ON_BUGFIX", "network_sinks_added": "NETWORK_SINK_ADDED",
                          "exec_sinks_added": "EXEC_SINK_ADDED", "dynamic_dispatch_added": "DYNAMIC_DISPATCH_ADDED",
                          "wall_clock_reads_added": "WALL_CLOCK_READ_ADDED"}}
def violations(kind, c, cum):
    rules = {k: v for k, v in BASE_POLICY.items() if k not in EXEMPT.get(kind, set())}; rules.update(KIND_POLICY.get(kind, {}))
    out = {code for k, code in rules.items() if c[k] > 0} | {"CUMULATIVE_" + code for k, code in rules.items() if cum[k] > 0}
    return sorted(out)

# owner passkey (EXAMPLE-ONLY Ed25519 credential, COSE alg -8) so the doc checker can verify a real WebAuthn assertion
OWNER_SEED = hashlib.sha256(b"qorhub-v0.4-EXAMPLE-ONLY-owner-passkey").digest()
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
ub64 = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
def trust_root_body():
    return {"rules_version": "roles.v0.4", "roles": [{"role": r, "class": c, "key_id": key_id(r), "vendor": v} for r, c, v in ROLES],
            "owner_rp_id": RP, "owner_origin": ORIGIN,
            "owner_credentials": [{"credential_id": "EXAMPLE-CRED-1", "alg": -8, "public_key": b64(ed_pub(OWNER_SEED))}]}
def entry_sha(e): return sha(jb(e))
def seq_of(E, et, **match):
    for e in reversed(E):
        if e["entry_type"] == et and all(e["body"].get(k) == v for k, v in match.items()): return e["seq"]
    raise KeyError(et)
def last(E, et, **match): return next(e for e in reversed(E) if e["entry_type"] == et and all(e["body"].get(k) == v for k, v in match.items()))
def run_body(target, commit, E, idx, tag, **kw):
    b = {"target": target, "commit": commit, "tree": ("4" if target == "BUILD" else "2") * 40,
         "code_tokens_sha256": sha(f"EXAMPLE code tokens {commit}".encode()), "tests_sealed_seq": seq_of(E, "tests_sealed"),
         "run_index": idx, "runner_image_digest": "sha256:" + sha(b"EXAMPLE runner image"), "lockfile_sha256": sha(b"EXAMPLE lockfile"),
         "seed": 20261129, "network": "NONE", "clock": "VIRTUAL", "reruns": 3, "n_flaky": 0,
         "stub_sha256": sha(b"EXAMPLE declared stub") if target == "BASE_WITH_STUB" else None,
         "per_test_results_sha256": sha(f"EXAMPLE per-test results {tag}".encode()),
         "new_pass": 0, "new_assert_fail": 0, "new_error": 0, "guard_pass": 3, "guard_fail": 0, "guard_error": 0}
    b.update(kw); return b
def chain(items):
    E, prev, attempts = [], None, {}
    for et, role, lease, ts, body in items:
        k = (et, lease); attempts[k] = attempts.get(k, 0) + 1
        e = make(prev, len(E), ts, et, T, role, lease, body, attempts[k]); E.append(e); prev = e
    return E
def approval_fields(E, commit=BUILD, **kw):
    f = {"repo": "example-org/example-repo", "commit": commit, "action": "MERGE", "spend_cap_cents": 0, "nonce": "d" * 32,
         "task_id": T, "valid_until_ms": 1795956000000, "task_kind": "BUGFIX",
         "blast_radius_entry_sha256": entry_sha(last(E, "blast_radius")), "tests_run_entry_sha256": entry_sha(last(E, "tests_run", target="BUILD")),
         "reveal_entry_sha256": entry_sha(last(E, "reveal")), "adequacy_review_entry_sha256": entry_sha(last(E, "adequacy_review")),
         "trust_root_sha256": entry_sha(E[0]), "base_commit": BASE, "target_ref": REF, "log_head_seq": E[-1]["seq"], "log_head_sha256": entry_sha(E[-1])}
    f.update(kw); return f
def approval_body(fields, seed_=OWNER_SEED, flags=0x05, origin=ORIGIN):
    dig = hashlib.sha256(jb(fields)).digest()
    cdj = json.dumps({"type": "webauthn.get", "challenge": b64(dig), "origin": origin}, separators=(",", ":")).encode()
    ad = hashlib.sha256(RP.encode()).digest() + bytes([flags]) + (1).to_bytes(4, "big")
    sig = ed_sign(seed_, ad + hashlib.sha256(cdj).digest())
    return {"fields": fields, "fields_digest": dig.hex(), "webauthn": {"credential_id": "EXAMPLE-CRED-1", "alg": -8,
            "authenticator_data": b64(ad), "client_data_json": b64(cdj), "signature": b64(sig)}}

LB, LTB, LR, LTR = "L-00000000000000a4", "LT-00000000000000b4", "L-00000000000000c4", "LT-00000000000000d4"
def specs():
    c = counts(files_touched=3, lines_added=84, lines_removed=12)
    return [
     ("trust_root", "BROKER", None, 1795949990000, lambda E: trust_root_body()),
     ("task_open", "MANAGER", None, 1795950000000, lambda E: {"repo": "example-org/example-repo", "base_commit": BASE, "spend_cap_cents": 0,
        "author_role": "BUILDER-B", "task_kind": "BUGFIX", "title_sha256": sha(b"Fix off-by-one in pager (example)"),
        "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True}}),
     ("tests_sealed", "SPEC-A", None, 1795950300000, lambda E: {"author_role": "SPEC-A", "author_vendor": "VENDOR_A", "base_commit": BASE,
        "interface_sha256": sha(b"EXAMPLE public interface/spec"), "stub_sha256": sha(b"EXAMPLE declared stub"), "stub_raise_or_assert_count": 0,
        "suite_padded_sha256": sha(SUITE), "suite_ciphertext_sha256": sha(b"EXAMPLE suite ciphertext"), "block_bytes": 4096, "padded_blocks": 3,
        "n_tests": 12, "n_new": 9, "n_guard": 3, "suite_wall_clock_reads": 0, "max_build_runs": 2, "flake_reruns": 3}),
     ("tests_run", "RUNNER", None, 1795950400000, lambda E: run_body("BASE_WITH_STUB", BASE, E, 1, "base", new_assert_fail=9)),
     ("lease_grant", "BROKER", LB, 1795950460000, lambda E: {"lease_token_id": LTB, "holder_role": "BUILDER-B", "holder_platform": "DESKTOP_APP_Y",
        "expires_at_ms": 1795954060000, "heartbeat_ms": 900000, "client_mode": "POLL"}),
     ("build_commit", "BUILDER-B", LB, 1795952200000, lambda E: {"lease_token_id": LTB, "commit": BUILD, "tree": "4" * 40,
        "builder_vendor": "VENDOR_B", "tests_sealed_seq": seq_of(E, "tests_sealed")}),
     ("tests_reveal", "BROKER", None, 1795952260000, lambda E: {"tests_sealed_seq": seq_of(E, "tests_sealed"), "build_commit_seq": seq_of(E, "build_commit"),
        "review_commit_seq": None, "suite_padded_sha256_recomputed": sha(SUITE), "revealed_to": "RUNNER_SANDBOX"}),
     ("tests_run", "RUNNER", None, 1795952500000, lambda E: run_body("BUILD", BUILD, E, 1, "build1", new_pass=9)),
     ("submit_result", "BUILDER-B", LB, 1795952560000, lambda E: {"lease_token_id": LTB, "commit": BUILD,
        "padded_plaintext_sha256": sha(b"EXAMPLE padded author conclusions"), "ciphertext_sha256": sha(b"EXAMPLE author ciphertext"), "padded_bytes": 4096}),
     ("lease_grant", "BROKER", LR, 1795952600000, lambda E: {"lease_token_id": LTR, "holder_role": "REVIEWER-C", "holder_platform": "API_FRAMEWORK_Z",
        "expires_at_ms": 1795956200000, "heartbeat_ms": 900000, "client_mode": "PUSH"}),
     ("review_commit", "REVIEWER-C", LR, 1795953000000, lambda E: {"lease_token_id": LTR, "submit_seq": seq_of(E, "submit_result"),
        "author_ciphertext_sha256": sha(b"EXAMPLE author ciphertext"), "findings_padded_sha256": sha(b"EXAMPLE padded findings"),
        "findings_ciphertext_sha256": sha(b"EXAMPLE findings ciphertext"), "reviewer_vendor": "VENDOR_C"}),
     ("reveal", "BROKER", None, 1795953060000, lambda E: {"submit_seq": seq_of(E, "submit_result"), "review_commit_seq": seq_of(E, "review_commit"),
        "author_padded_sha256_recomputed": sha(b"EXAMPLE padded author conclusions"),
        "findings_padded_sha256_recomputed": sha(b"EXAMPLE padded findings"), "verdict": "PASS"}),
     ("tests_reveal", "BROKER", None, 1795953070000, lambda E: {"tests_sealed_seq": seq_of(E, "tests_sealed"), "build_commit_seq": seq_of(E, "build_commit"),
        "review_commit_seq": seq_of(E, "review_commit"), "suite_padded_sha256_recomputed": sha(SUITE), "revealed_to": "REVIEWER"}),
     ("adequacy_review", "REVIEWER-C", None, 1795953100000, lambda E: {"tests_reveal_seq": seq_of(E, "tests_reveal", revealed_to="REVIEWER"),
        "build_commit_seq": seq_of(E, "build_commit"), "verdict": "PASS", "stub_checked": True, "reviewer_vendor": "VENDOR_C"}),
     ("blast_radius", "GATE", None, 1795953120000, lambda E: {"commit": BUILD, "base_commit": BASE, "baseline_commit": BASE, "prev_blast_seq": None,
        "task_kind": "BUGFIX", "fingerprinter_version": "fp.v0.3", "rule_version": "blast.v0.3",
        "counts": dict(c), "cumulative_counts": dict(c), "violations": violations("BUGFIX", c, c)}),
     ("gate_decision", "GATE", None, 1795953180000, lambda E: {"decision": "ADVANCE", "reasons": ["ALL_CHECKS_TRUE"], "rule_version": "gate.v0.4",
        "commit": BUILD, "input_seqs": [x["seq"] for x in E], "needs_approval": True}),
     ("approval", "BROKER", None, 1795953600000, lambda E: approval_body(approval_fields(E))),
     ("advance", "BROKER", None, 1795953660000, lambda E: {"approval_seq": seq_of(E, "approval"), "target_ref": REF,
        "target_head_before": BASE, "merged_commit": BUILD, "method": "FAST_FORWARD"}),
    ]
def build_from(spec_list):
    E = []
    for et, role, lease, ts, fn in spec_list:
        E = chain([(x["entry_type"], x["role"], x["lease_id"], x["ts_ms"], x["body"]) for x in E] + [(et, role, lease, ts, fn(E))])
    return E
def build():
    E = build_from(specs())
    (HERE / "examples.jsonl").write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in E))
    (HERE / "PINNED_TRUST_ROOT_SHA256").write_text(entry_sha(E[0]) + "\n")
def extends(log, known_seq, known_sha): return known_seq < len(log) and entry_sha(log[known_seq]) == known_sha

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



def verify_webauthn(a, root):
    """Doc-side WebAuthn check for COSE alg -8 (Ed25519) only; ES256 (-7) is reported as UNCHECKED."""
    w = a["webauthn"]; cred = next((c for c in root["owner_credentials"] if c["credential_id"] == w["credential_id"]), None)
    if not cred: return "OWNER_CREDENTIAL_UNKNOWN"
    if cred["alg"] != w["alg"]: return "OWNER_ALG_MISMATCH"
    try: cdj = ub64(w["client_data_json"]); ad = ub64(w["authenticator_data"]); cd = json.loads(cdj)
    except Exception: return "WEBAUTHN_MALFORMED"
    if cd.get("type") != "webauthn.get" or cd.get("origin") != root["owner_origin"]: return "WEBAUTHN_ORIGIN"
    if ub64(cd["challenge"]).hex() != a["fields_digest"]: return "WEBAUTHN_CHALLENGE"
    if ad[:32] != hashlib.sha256(root["owner_rp_id"].encode()).digest(): return "WEBAUTHN_RPID"
    if not (ad[32] & 0x01 and ad[32] & 0x04): return "WEBAUTHN_NO_USER_VERIFICATION"
    if w["alg"] != -8: return "WEBAUTHN_ES256_UNCHECKED"
    try: sig = ub64(w["signature"])
    except Exception: return "WEBAUTHN_MALFORMED"
    if not ed_verify(ub64(cred["public_key"]), ad + hashlib.sha256(cdj).digest(), sig): return "OWNER_SIGNATURE"
    return None

def replay_rules(E, pinned_root=None):
    errs = []
    if not E or E[0]["entry_type"] != "trust_root": return ["NO_TRUST_ROOT"]
    root = E[0]["body"]; rsha = entry_sha(E[0])
    pinned_root = pinned_root or (HERE / "PINNED_TRUST_ROOT_SHA256").read_text().strip()
    if rsha != pinned_root: errs.append("TRUST_ROOT_NOT_PINNED")
    R = {r["role"]: r for r in root["roles"]}
    # F1: role keys pinned, entry type authorised by class; F9: timestamps monotone
    for e in E:
        r = R.get(e["role"])
        if not r or r["key_id"] != e["key_id"]: errs.append("KEY_NOT_IN_TRUST_ROOT")
        elif r["class"] not in ALLOWED[e["entry_type"]]: errs.append("ROLE_NOT_ALLOWED_FOR_ENTRY_TYPE")
        if e["entry_type"] == "trust_root" and e["seq"] != 0: errs.append("SECOND_TRUST_ROOT")
    for a, b in zip(E, E[1:]):
        if b["ts_ms"] < a["ts_ms"]: errs.append("TS_NOT_MONOTONE")
    vendor = lambda role: R.get(role, {}).get("vendor")
    by = lambda t, lo=-1, hi=10**9: [e for e in E if e["entry_type"] == t and lo < e["seq"] < hi]
    topen = (by("task_open") or [None])[0]
    # F9: lease state
    active = {}
    for e in E:
        b = e["body"]
        if e["entry_type"] == "lease_grant":
            active[e["lease_id"]] = {"token": b["lease_token_id"], "holder": b["holder_role"], "exp": b["expires_at_ms"]}
        elif e["entry_type"] in ("lease_expire", "lease_reclaim"):
            active.pop(e["lease_id"], None)
        if e["entry_type"] in LEASED:
            L = active.get(e["lease_id"])
            if not L or L["token"] != b.get("lease_token_id") or L["holder"] != e["role"]: errs.append("NO_ACTIVE_LEASE")
            elif e["ts_ms"] > L["exp"]: errs.append("STALE_LEASE")
            elif e["entry_type"] == "check_in": L["exp"] = b["new_expires_at_ms"]
    # F4: epochs
    seals = by("tests_sealed")
    if len(seals) > 2: errs.append("RESEAL_MORE_THAN_ONCE")
    rulings = by("contest_ruling")
    contests = {c["seq"]: c for c in by("test_contest")}
    for r in rulings:
        c = contests.get(r["body"]["test_contest_seq"])
        if not c: errs.append("RULING_WITHOUT_CONTEST"); continue
        if r["role"] == c["role"]: errs.append("SELF_RULING")
        if r["body"]["arbiter_vendor"] != vendor(r["role"]): errs.append("ARBITER_VENDOR_MISMATCH")
    for i, s in enumerate(seals):
        lo = s["seq"]; hi = seals[i + 1]["seq"] if i + 1 < len(seals) else 10**9; sb = s["body"]
        if i == 1:
            prior = seals[0]
            ok = [r for r in rulings if prior["seq"] < r["seq"] < lo and r["body"]["ruling"] == "TEST_DEFECT"]
            if not ok: errs.append("RESEAL_WITHOUT_TEST_DEFECT")
            if sb["suite_padded_sha256"] == prior["body"]["suite_padded_sha256"]: errs.append("RESEAL_SAME_SUITE")
        if sb["n_new"] + sb["n_guard"] != sb["n_tests"]: errs.append("SUITE_CLASS_COUNT_MISMATCH")
        if sb["suite_wall_clock_reads"]: errs.append("WALL_CLOCK_IN_SUITE")
        if sb["stub_raise_or_assert_count"]: errs.append("STUB_RAISES_OR_ASSERTS")
        if topen and sb["base_commit"] != topen["body"]["base_commit"]: errs.append("SEAL_WRONG_BASE")
        runs = [e for e in by("tests_run", lo, hi) if e["body"]["tests_sealed_seq"] == lo]
        bases = [e for e in runs if e["body"]["target"] == "BASE_WITH_STUB"]
        builds = [e for e in runs if e["body"]["target"] == "BUILD"]
        bcs = [e for e in by("build_commit", lo, hi)]
        bleases = [e for e in by("lease_grant", lo, hi) if R.get(e["body"]["holder_role"], {}).get("class") == "BUILDER"]
        clean = [e for e in bases if e["body"]["commit"] == sb["base_commit"] and e["body"]["stub_sha256"] == sb["stub_sha256"]
                 and not e["body"]["new_pass"] and not e["body"]["new_error"] and e["body"]["new_assert_fail"] == sb["n_new"]
                 and e["body"]["guard_pass"] == sb["n_guard"] and not e["body"]["guard_fail"] and not e["body"]["guard_error"] and not e["body"]["n_flaky"]]
        for e in bases:
            if e["body"]["stub_sha256"] != sb["stub_sha256"]: errs.append("STUB_NOT_THE_SEALED_STUB")
            if e["body"]["new_error"]: errs.append("VACUITY_BY_ERROR_NOT_ASSERTION")
            if e["body"]["new_pass"]: errs.append("VACUOUS_NEW_TEST_PASSES_ON_BASE")
        if bleases and (not clean or clean[0]["seq"] > bleases[0]["seq"]): errs.append("NO_CLEAN_BASE_RUN_BEFORE_LEASE")
        for bc in bcs:
            if bc["body"]["tests_sealed_seq"] != lo: errs.append("BUILD_COMMIT_WRONG_EPOCH")
            if vendor(bc["role"]) == sb["author_vendor"] or bc["role"] == s["role"] or bc["body"]["builder_vendor"] != vendor(bc["role"]):
                errs.append("TEST_AUTHOR_EQUALS_BUILDER_OR_VENDOR_MISMATCH")
        if sb["author_vendor"] != vendor(s["role"]): errs.append("AUTHOR_VENDOR_MISMATCH")
        if [x["body"]["run_index"] for x in builds] != list(range(1, len(builds) + 1)): errs.append("RUN_INDEX_NOT_SEQUENTIAL")
        if len(builds) > sb["max_build_runs"]: errs.append("RUN_CAP_EXCEEDED")
        for x in runs:
            xb = x["body"]
            if xb["reruns"] < sb["flake_reruns"]: errs.append("RERUNS_BELOW_SEALED")
            if (xb["runner_image_digest"], xb["lockfile_sha256"], xb["seed"]) != (runs[0]["body"]["runner_image_digest"], runs[0]["body"]["lockfile_sha256"], runs[0]["body"]["seed"]):
                errs.append("RUNNER_ENV_CHANGED")
        bc_by_commit = {bc["body"]["commit"]: bc for bc in bcs}
        for x in builds:
            xb = x["body"]; bc = bc_by_commit.get(xb["commit"])
            if not bc: errs.append("TESTS_RUN_WRONG_COMMIT")
            elif xb["tree"] != bc["body"]["tree"]: errs.append("TESTS_RUN_TREE_MISMATCH")
            if xb["stub_sha256"] is not None: errs.append("STUB_ON_BUILD_RUN")
            if xb["new_pass"] + xb["new_assert_fail"] + xb["new_error"] != sb["n_new"] or xb["guard_pass"] + xb["guard_fail"] + xb["guard_error"] != sb["n_guard"]:
                errs.append("TEST_COUNT_MISMATCH")
        seen = {}
        for x in builds:
            k = x["body"]["code_tokens_sha256"]; r_ = x["body"]["per_test_results_sha256"]
            if k in seen and seen[k] != r_: errs.append("FLAKY_ACROSS_RUNS")
            seen.setdefault(k, r_)
        for tr in by("tests_reveal", lo, hi):
            if tr["body"]["suite_padded_sha256_recomputed"] != sb["suite_padded_sha256"]: errs.append("SUITE_HASH_MISMATCH")
            if tr["body"]["revealed_to"] == "RUNNER_SANDBOX" and not [bc for bc in bcs if bc["seq"] < tr["seq"]]: errs.append("REVEAL_BEFORE_BUILD_COMMIT")
            if tr["body"]["revealed_to"] == "REVIEWER":
                rc = [x for x in by("review_commit") if x["seq"] < tr["seq"] and x["seq"] == tr["body"]["review_commit_seq"]]
                if not rc: errs.append("SUITE_TO_REVIEWER_BEFORE_REVIEW_COMMIT")
        # F5: disclosure and contests in this epoch
        for d in by("failure_disclosure", lo, hi):
            prior = [x for x in builds if x["seq"] < d["seq"]]
            red = prior and (prior[-1]["body"]["new_assert_fail"] or prior[-1]["body"]["new_error"] or prior[-1]["body"]["guard_fail"] or prior[-1]["body"]["guard_error"])
            if len(prior) < sb["max_build_runs"] or not red or prior[-1]["seq"] != d["body"]["tests_run_seq"]: errs.append("DISCLOSURE_NOT_AFTER_RED_CAPPED_RUN")
            open_leases = [k for k, L in active.items() if L["holder"] == d["body"]["disclosed_to_role"]]
            nxt = next((x for x in E if x["seq"] > d["seq"]), None)
            held = [g for g in by("lease_grant", -1, d["seq"]) if g["body"]["holder_role"] == d["body"]["disclosed_to_role"]]
            ended = {x["lease_id"] for x in E if x["entry_type"] in ("lease_expire", "lease_reclaim") and x["seq"] < d["seq"]}
            still = [g for g in held if g["lease_id"] not in ended]
            if still and not (nxt and nxt["entry_type"] == "lease_reclaim" and nxt["lease_id"] == still[-1]["lease_id"] and nxt["body"]["reason"] == "DISCLOSED"):
                errs.append("DISCLOSED_LEASE_NOT_RECLAIMED")
            relet = [g for g in by("lease_grant", d["seq"], hi) if g["body"]["holder_role"] == d["body"]["disclosed_to_role"]]
            if relet: errs.append("DISCLOSED_BUILDER_RELEASED_SAME_SUITE")
        for c in by("test_contest", lo, hi):
            cb = c["body"]
            if cb["scope"] == "SUITE" and cb["test_id_sha256"] is not None: errs.append("SUITE_CONTEST_NAMES_A_TEST")
            if cb["scope"] == "TEST":
                ds = [d for d in by("failure_disclosure", lo, c["seq"]) if d["body"]["tests_run_seq"] == cb["tests_run_seq"] and d["body"]["disclosed_to_role"] == c["role"]]
                if not ds: errs.append("TEST_CONTEST_WITHOUT_MATCHING_DISCLOSURE")
            if cb["filed_by_role"] != c["role"]: errs.append("CONTEST_FILER_MISMATCH")
            rs = [r for r in rulings if r["body"]["test_contest_seq"] == c["seq"]]
            if not rs: errs.append("CONTEST_UNRESOLVED_HOLD")
            elif rs[-1]["body"]["ruling"] != "TEST_DEFECT": errs.append("CONTEST_RULED_" + rs[-1]["body"]["ruling"] + "_HOLD")
            elif hi == 10**9: errs.append("TEST_DEFECT_WITHOUT_RESEAL_HOLD")
    # F3: blind review and adequacy by a third role and vendor
    cur = seals[-1] if seals else None
    sub = (by("submit_result") or [None])[-1]; rc = (by("review_commit") or [None])[-1]; rv = (by("reveal") or [None])[-1]
    if sub and rc and rv:
        if rc["body"]["author_ciphertext_sha256"] != sub["body"]["ciphertext_sha256"]: errs.append("REVIEW_SAW_OTHER_CIPHERTEXT")
        if rv["body"]["author_padded_sha256_recomputed"] != sub["body"]["padded_plaintext_sha256"]: errs.append("AUTHOR_REVEAL_MISMATCH")
        if rv["body"]["findings_padded_sha256_recomputed"] != rc["body"]["findings_padded_sha256"]: errs.append("FINDINGS_REVEAL_MISMATCH")
        if rv["body"]["verdict"] != "PASS": errs.append("REVIEW_VERDICT_NOT_PASS")
        if rc["body"]["reviewer_vendor"] != vendor(rc["role"]): errs.append("REVIEWER_VENDOR_MISMATCH")
    if cur and rc:
        bcv = vendor((by("build_commit") or [{"role": None}])[-1]["role"])
        if rc["role"] in (cur["role"], (by("build_commit") or [{"role": None}])[-1]["role"]): errs.append("REVIEWER_NOT_THIRD_ROLE")
        if topen and topen["body"]["reviewer_rule"]["differ_vendor"] and vendor(rc["role"]) in (cur["body"]["author_vendor"], bcv):
            errs.append("REVIEWER_NOT_THIRD_VENDOR")
    adq = (by("adequacy_review") or [None])[-1]
    if cur and not adq: errs.append("NO_ADEQUACY_REVIEW")
    if adq:
        if adq["body"]["verdict"] != "PASS" or not adq["body"]["stub_checked"]: errs.append("ADEQUACY_NOT_PASS")
        if rc and adq["role"] != rc["role"]: errs.append("ADEQUACY_NOT_BY_REVIEWER")
        tr = next((x for x in E if x["seq"] == adq["body"]["tests_reveal_seq"]), None)
        if not tr or tr["entry_type"] != "tests_reveal" or tr["body"]["revealed_to"] != "REVIEWER": errs.append("ADEQUACY_WITHOUT_LOGGED_SUITE_REVEAL")
    # F6: blast radius bound to the task kind, baseline, and a monotone running sum
    advs = by("advance")
    for b_ in by("blast_radius"):
        bb = b_["body"]; bc = (by("build_commit", -1, b_["seq"]) or [None])[-1]
        if not bc or bb["commit"] != bc["body"]["commit"]: errs.append("BLAST_WRONG_COMMIT")
        if topen and (bb["task_kind"] != topen["body"]["task_kind"] or bb["base_commit"] != topen["body"]["base_commit"]): errs.append("BLAST_KIND_OR_BASE_UNBOUND")
        prior_adv = [a for a in advs if a["seq"] < b_["seq"]]
        want_baseline = prior_adv[-1]["body"]["merged_commit"] if prior_adv else (topen["body"]["base_commit"] if topen else None)
        if bb["baseline_commit"] != want_baseline: errs.append("BASELINE_NOT_LAST_APPROVED")
        prev = next((x for x in E if x["seq"] == bb["prev_blast_seq"]), None) if bb["prev_blast_seq"] is not None else None
        if bb["prev_blast_seq"] is not None and (not prev or prev["entry_type"] != "blast_radius"): errs.append("PREV_BLAST_MISSING")
        if prior_adv and prev and prev["seq"] < prior_adv[-1]["seq"]: errs.append("PREV_BLAST_BEFORE_BASELINE")
        unapproved = [x for x in by("blast_radius", (prior_adv[-1]["seq"] if prior_adv else -1), b_["seq"])]
        if unapproved and (not prev or prev["seq"] != unapproved[-1]["seq"]): errs.append("PREV_BLAST_SKIPPED")
        want_cum = {k: bb["counts"][k] + (prev["body"]["cumulative_counts"][k] if prev else 0) for k in KEYS}
        if bb["cumulative_counts"] != want_cum: errs.append("CUMULATIVE_SUM_MISMATCH")
        want = violations(bb["task_kind"], bb["counts"], bb["cumulative_counts"])
        if bb["violations"] != want: errs.append("BLAST_VIOLATIONS_MISMATCH")
        if want: errs.append("BLAST_POLICY_HOLD")
    # F2: tripwires, gate decision, approval and advance bindings
    if by("tripwire"): errs.append("TRIPWIRE_HOLD")
    for ap in by("approval"):
        a = ap["body"]; f = a["fields"]
        if a["fields_digest"] != sha(jb(f)): errs.append("APPROVAL_DIGEST")
        w = verify_webauthn(a, root)
        if w: errs.append(w)
        hashes = {entry_sha(x): x for x in E if x["seq"] < ap["seq"]}
        g = lambda k: hashes.get(f[k])
        lastbuild = (by("tests_run", -1, ap["seq"]) and [x for x in by("tests_run", -1, ap["seq"]) if x["body"]["target"] == "BUILD"] or [None])[-1]
        tr = g("tests_run_entry_sha256")
        if not tr or tr is not lastbuild: errs.append("APPROVAL_NOT_BOUND_TO_LATEST_BUILD_RUN")
        elif any(tr["body"][k] for k in ("new_assert_fail", "new_error", "guard_fail", "guard_error", "n_flaky")): errs.append("APPROVAL_BOUND_TO_RED_RUN")
        for k, et in (("blast_radius_entry_sha256", "blast_radius"), ("reveal_entry_sha256", "reveal"), ("adequacy_review_entry_sha256", "adequacy_review")):
            x = g(k)
            if not x or x["entry_type"] != et or x is not (by(et, -1, ap["seq"]) or [None])[-1]: errs.append("APPROVAL_" + et.upper() + "_UNBOUND")
        if f["trust_root_sha256"] != rsha: errs.append("APPROVAL_TRUST_ROOT_MISMATCH")
        if not extends(E, f["log_head_seq"], f["log_head_sha256"]) or f["log_head_seq"] != ap["seq"] - 1: errs.append("APPROVAL_LOG_HEAD_MISMATCH")
        if topen and (f["repo"] != topen["body"]["repo"] or f["task_kind"] != topen["body"]["task_kind"] or f["base_commit"] != topen["body"]["base_commit"]):
            errs.append("APPROVAL_TASK_FIELDS_MISMATCH")
        if f["task_id"] != ap["task_id"]: errs.append("APPROVAL_TASK_ID_MISMATCH")
        if ap["ts_ms"] > f["valid_until_ms"]: errs.append("APPROVAL_EXPIRED")
        gd = [x for x in by("gate_decision") if (g("blast_radius_entry_sha256") or {"seq": 10**9})["seq"] < x["seq"] < ap["seq"]]
        if not gd or gd[-1]["body"]["decision"] != "ADVANCE" or gd[-1]["body"]["commit"] != f["commit"] or not gd[-1]["body"]["needs_approval"]:
            errs.append("NO_MATCHING_ADVANCE_GATE_DECISION")
    nonces = [x["body"]["fields"]["nonce"] for x in by("approval")]
    if len(nonces) != len(set(nonces)): errs.append("APPROVAL_NONCE_REUSE")
    used = set()
    for ad_ in advs:
        b = ad_["body"]; ap = next((x for x in E if x["seq"] == b["approval_seq"] and x["entry_type"] == "approval"), None)
        if not ap: errs.append("ADVANCE_WITHOUT_APPROVAL"); continue
        if b["approval_seq"] in used: errs.append("APPROVAL_USED_TWICE")
        used.add(b["approval_seq"]); f = ap["body"]["fields"]
        if f["action"] != "MERGE": errs.append("ADVANCE_ACTION_NOT_MERGE")
        if ad_["ts_ms"] > f["valid_until_ms"]: errs.append("ADVANCE_AFTER_APPROVAL_EXPIRY")
        if b["target_ref"] != f["target_ref"]: errs.append("ADVANCE_WRONG_REF")
        if b["target_head_before"] != f["base_commit"]: errs.append("TARGET_MOVED")
        if b["merged_commit"] != f["commit"]: errs.append("ADVANCE_WRONG_COMMIT")
    return errs

LE, LTE = "L-00000000000000e4", "LT-00000000000000f4"
def specs_reseal():
    sp = specs(); head = sp[:7]   # trust_root .. tests_reveal(RUNNER_SANDBOX)
    rest = sp[8:]                 # submit_result .. advance (templates)
    red = dict(new_pass=8, new_assert_fail=1)
    ep1 = [
     ("tests_run", "RUNNER", None, 1795952500000, lambda E: run_body("BUILD", BUILD, E, 1, "red", **red)),
     ("tests_run", "RUNNER", None, 1795952510000, lambda E: run_body("BUILD", BUILD, E, 2, "red", **red)),
     ("failure_disclosure", "BROKER", None, 1795952520000, lambda E: {"tests_run_seq": seq_of(E, "tests_run", target="BUILD"),
        "disclosed_to_role": "BUILDER-B", "failing_ids_sha256": sha(b"EXAMPLE failing ids"), "n_failing": 1, "failure_text_sha256": sha(b"EXAMPLE failure text")}),
     ("lease_reclaim", "BROKER", LB, 1795952521000, lambda E: {"lease_token_id": LTB, "reason": "DISCLOSED", "last_check_in_seq": None}),
     ("test_contest", "BUILDER-B", None, 1795952530000, lambda E: {"scope": "TEST", "tests_run_seq": seq_of(E, "tests_run", target="BUILD"),
        "test_id_sha256": "a" * 64, "filed_by_role": "BUILDER-B"}),
     ("contest_ruling", "ARBITER-D", None, 1795952540000, lambda E: {"test_contest_seq": seq_of(E, "test_contest"), "ruling": "TEST_DEFECT", "arbiter_vendor": "VENDOR_D"}),
     ("tests_sealed", "SPEC-A", None, 1795952600000, lambda E: {**sp[2][4](E), "suite_padded_sha256": sha(SUITE2), "suite_ciphertext_sha256": sha(b"EXAMPLE suite2 ciphertext")}),
     ("tests_run", "RUNNER", None, 1795952610000, lambda E: run_body("BASE_WITH_STUB", BASE, E, 1, "base2", new_assert_fail=9)),
     ("lease_grant", "BROKER", LE, 1795952620000, lambda E: {"lease_token_id": LTE, "holder_role": "BUILDER-E", "holder_platform": "DESKTOP_APP_W",
        "expires_at_ms": 1795956220000, "heartbeat_ms": 900000, "client_mode": "POLL"}),
     ("build_commit", "BUILDER-E", LE, 1795952700000, lambda E: {"lease_token_id": LTE, "commit": BUILD2, "tree": "7" * 40,
        "builder_vendor": "VENDOR_E", "tests_sealed_seq": seq_of(E, "tests_sealed")}),
     ("tests_reveal", "BROKER", None, 1795952710000, lambda E: {"tests_sealed_seq": seq_of(E, "tests_sealed"), "build_commit_seq": seq_of(E, "build_commit"),
        "review_commit_seq": None, "suite_padded_sha256_recomputed": sha(SUITE2), "revealed_to": "RUNNER_SANDBOX"}),
     ("tests_run", "RUNNER", None, 1795952800000, lambda E: run_body("BUILD", BUILD2, E, 1, "green2", new_pass=9, tree="7" * 40,
        code_tokens_sha256=sha(b"EXAMPLE code tokens build2"))),
     ("submit_result", "BUILDER-E", LE, 1795952860000, lambda E: {**rest[0][4](E), "lease_token_id": LTE, "commit": BUILD2}),
    ]
    tail = []
    for et, role, lease, ts, fn in rest[1:]:
        if et == "tests_reveal":
            fn = (lambda f: lambda E: {**f(E), "suite_padded_sha256_recomputed": sha(SUITE2)})(fn)
        if et == "blast_radius":
            fn = (lambda f: lambda E: {**f(E), "commit": BUILD2})(fn)
        if et == "gate_decision":
            fn = (lambda f: lambda E: {**f(E), "commit": BUILD2})(fn)
        if et == "approval":
            fn = lambda E: approval_body(approval_fields(E, commit=BUILD2))
        if et == "advance":
            fn = (lambda f: lambda E: {**f(E), "merged_commit": BUILD2})(fn)
        tail.append((et, role, lease, ts + 300000, fn))   # tail shifted 5 min after epoch 2
    return head + ep1 + tail

def check():
    lines = (HERE / "examples.jsonl").read_text().splitlines(); E = [json.loads(x) for x in lines]
    results = []
    def rec(name, errs, expect):
        hit = [x for x in errs if expect and expect in x]
        passed = (not errs) if expect is False else bool(hit); results.append(passed)
        print(f"{'OK  ' if passed else 'FAIL'} {name}: {'rejected' if errs else 'accepted'}" + (f" ({(hit or errs)[0]})" if errs else ""))
    def full(E_):
        errs = check_chain([json.dumps(x, separators=(",", ":")) for x in E_]); return errs or replay_rules(E_)
    def V(edit, base=specs):
        sp = base(); edit(sp); return full(build_from(sp))
    def idx(sp, et, n=0, **m):
        return [i for i, x in enumerate(sp) if x[0] == et][n]
    def body(et, n=0, base_fn=None, **kw):
        def f(sp):
            i = idx(sp, et, n); a, role, lease, ts, fn = sp[i]
            sp[i] = (a, role, lease, ts, lambda E, fn=fn: {**fn(E), **kw})
        return f
    def role(et, new_role, n=0):
        def f(sp):
            i = idx(sp, et, n); a, r, lease, ts, fn = sp[i]; sp[i] = (a, new_role, lease, ts, fn)
        return f
    def appr(**kw):
        def f(sp):
            i = idx(sp, "approval"); a, r, lease, ts, fn = sp[i]
            sp[i] = (a, r, lease, ts, lambda E: approval_body(approval_fields(E, **kw)))
        return f
    def seq(*fs):
        def f(sp):
            for g in fs: g(sp)
        return f
    def insert_before(et, entry, n=0):
        def f(sp): sp.insert(idx(sp, et, n), entry)
        return f
    def drop(et, n=0):
        def f(sp): sp.pop(idx(sp, et, n))
        return f
    rec(f"examples chain ({len(E)} entries): schema, no floats, prev_hash, Ed25519", check_chain(lines), False)
    rec("examples pass all v0.4 replay rules (trust root pinned, owner passkey signature checked)", replay_rules(E), False)
    RS = build_from(specs_reseal())
    rec(f"legitimate re-seal chain ({len(RS)} entries: red runs, disclosure, reclaim, contest, TEST_DEFECT, new suite, new builder)", full(RS), False)
    # ---- F1 trust root and roles
    def forge_all():
        F = []
        prev = None
        for e in E:
            e = json.loads(json.dumps(e)); e.pop("sig")
            s_ = hashlib.sha256(b"throwaway:" + e["role"].encode()).digest(); e["key_id"] = "ed25519:" + ed_pub(s_).hex()
            if e["entry_type"] == "trust_root":
                for r in e["body"]["roles"]: r["key_id"] = "ed25519:" + ed_pub(hashlib.sha256(b"throwaway:" + r["role"].encode()).digest()).hex()
            e["prev_hash"] = sha(jb(prev)) if prev else ZERO
            e["sig"] = ed_sign(s_, unsigned_bytes(e)).hex(); F.append(e); prev = e
        return F
    rec("[F1] whole chain re-signed with throwaway keys and its own trust root", full(forge_all()), "TRUST_ROOT_NOT_PINNED")
    X = json.loads(json.dumps(E)); x = X[7]; x.pop("sig"); s_ = hashlib.sha256(b"throwaway:RUNNER").digest()
    x["key_id"] = "ed25519:" + ed_pub(s_).hex(); x["sig"] = ed_sign(s_, unsigned_bytes(x)).hex()
    for i in range(8, len(X)):
        X[i].pop("sig"); X[i]["prev_hash"] = sha(jb(X[i - 1])); X[i]["sig"] = ed_sign(seed(X[i]["role"]), unsigned_bytes(X[i])).hex()
    rec("[F1] one entry signed by a key not in the trust root", replay_rules(X), "KEY_NOT_IN_TRUST_ROOT")
    rec("[F1] builder key signs a tests_run entry", V(role("tests_run", "BUILDER-B", 1)), "ROLE_NOT_ALLOWED_FOR_ENTRY_TYPE")
    other = hashlib.sha256(b"not-the-owner").digest()
    def bad_owner(sp):
        i = idx(sp, "approval"); a, r, lease, ts, fn = sp[i]; sp[i] = (a, r, lease, ts, lambda E: approval_body(approval_fields(E), seed_=other))
    rec("[F1] owner assertion signed by another key", V(bad_owner), "OWNER_SIGNATURE")
    def no_uv(sp):
        i = idx(sp, "approval"); a, r, lease, ts, fn = sp[i]; sp[i] = (a, r, lease, ts, lambda E: approval_body(approval_fields(E), flags=0x01))
    rec("[F1] owner assertion without user verification", V(no_uv), "WEBAUTHN_NO_USER_VERIFICATION")
    # ---- F2 approval / advance
    rec("[F2] second advance reuses the approval", V(lambda sp: sp.append(sp[-1][:3] + (1795953700000,) + sp[-1][4:])), "APPROVAL_USED_TWICE")
    rec("[F2] approval for SPEND used to merge", V(appr(action="SPEND")), "ADVANCE_ACTION_NOT_MERGE")
    rec("[F2] advance after the approval expired", V(appr(valid_until_ms=1795953630000)), "ADVANCE_AFTER_APPROVAL_EXPIRY")
    def bind_base_run(sp):
        i = idx(sp, "approval"); a, r, lease, ts, fn = sp[i]
        sp[i] = (a, r, lease, ts, lambda E: approval_body(approval_fields(E, tests_run_entry_sha256=entry_sha(last(E, "tests_run", target="BASE_WITH_STUB")))))
    rec("[F2] approval bound to the base run", V(bind_base_run), "APPROVAL_NOT_BOUND_TO_LATEST_BUILD_RUN")
    rec("[F2] blind-review verdict FAIL", V(body("reveal", verdict="FAIL")), "REVIEW_VERDICT_NOT_PASS")
    rec("[F2] gate decided HOLD", V(body("gate_decision", decision="HOLD")), "NO_MATCHING_ADVANCE_GATE_DECISION")
    rec("[F2] a tripwire was logged", V(insert_before("approval", ("tripwire", "RUNNER", None, 1795953190000,
        lambda E: {"kind": "CANARY", "detail_code": "EXAMPLE_CANARY", "related_seq": None}))), "TRIPWIRE_HOLD")
    rec("[F2] approval names another repo", V(appr(repo="other-org/other-repo")), "APPROVAL_TASK_FIELDS_MISMATCH")
    # ---- F3 adequacy
    rec("[F3] broker signs the adequacy review", V(role("adequacy_review", "BROKER")), "ROLE_NOT_ALLOWED_FOR_ENTRY_TYPE")
    rec("[F3] suite shown to the reviewer before its blind commit", V(body("tests_reveal", 1, review_commit_seq=None)), "SUITE_TO_REVIEWER_BEFORE_REVIEW_COMMIT")
    def adq_without_reveal(sp):
        sp.pop(idx(sp, "tests_reveal", 1)); i = idx(sp, "adequacy_review"); a, r, lease, ts, fn = sp[i]
        sp[i] = (a, r, lease, ts, lambda E: {**{"tests_reveal_seq": seq_of(E, "tests_reveal"), "build_commit_seq": seq_of(E, "build_commit"),
                 "verdict": "PASS", "stub_checked": True, "reviewer_vendor": "VENDOR_C"}})
    rec("[F3] adequacy review with no logged suite reveal to the reviewer", V(adq_without_reveal), "ADEQUACY_WITHOUT_LOGGED_SUITE_REVEAL")
    def reviewer_a(sp):
        for i, x in enumerate(sp):
            if x[0] in ("review_commit", "adequacy_review"):
                sp[i] = (x[0], "REVIEWER-A", x[2], x[3], (lambda f: lambda E: {**f(E), "reviewer_vendor": "VENDOR_A"})(x[4]))
            if x[0] == "lease_grant" and i > 5:
                sp[i] = (x[0], x[1], x[2], x[3], (lambda f: lambda E: {**f(E), "holder_role": "REVIEWER-A"})(x[4]))
    rec("[F3] reviewer from the test author's vendor", V(reviewer_a), "REVIEWER_NOT_THIRD_VENDOR")
    rec("[F3] reveal logs a different author hash", V(body("reveal", author_padded_sha256_recomputed="e" * 64)), "AUTHOR_REVEAL_MISMATCH")
    # ---- F4 epochs
    rec("[F4] run_index 1 used twice", V(insert_before("submit_result", ("tests_run", "RUNNER", None, 1795952510000,
        lambda E: run_body("BUILD", BUILD, E, 1, "build1", new_pass=9)))), "RUN_INDEX_NOT_SEQUENTIAL")
    rec("[F4] no base run before the builder lease", V(drop("tests_run")), "NO_CLEAN_BASE_RUN_BEFORE_LEASE")
    rec("[F4] base run with a flaky result", V(body("tests_run", 0, n_flaky=1)), "NO_CLEAN_BASE_RUN_BEFORE_LEASE")
    rec("[F4] re-seal with the same suite and no TEST_DEFECT ruling", V(seq(drop("contest_ruling"),
        body("tests_sealed", 1, suite_padded_sha256=sha(SUITE))), specs_reseal), "RESEAL_WITHOUT_TEST_DEFECT")
    rec("[F4] re-seal with an identical suite hash", V(body("tests_sealed", 1, suite_padded_sha256=sha(SUITE)), specs_reseal), "RESEAL_SAME_SUITE")
    # ---- F5 contest
    rec("[F5] builder rules on its own contest", V(role("contest_ruling", "BUILDER-B"), specs_reseal), "ROLE_NOT_ALLOWED_FOR_ENTRY_TYPE")
    rec("[F5] arbiter claims a vendor it does not have", V(body("contest_ruling", arbiter_vendor="VENDOR_X"), specs_reseal), "ARBITER_VENDOR_MISMATCH")
    def pending(sp):
        sp.pop(idx(sp, "contest_ruling"))
    rec("[F5] contest left unresolved", V(pending, specs_reseal), "CONTEST_UNRESOLVED_HOLD")
    rec("[F5] contest ruled CODE_DEFECT but work continued", V(body("contest_ruling", ruling="CODE_DEFECT"), specs_reseal), "CONTEST_RULED_CODE_DEFECT_HOLD")
    rec("[F5] disclosure after a green run", V(body("tests_run", 2, new_pass=9, new_assert_fail=0), specs_reseal), "DISCLOSURE_NOT_AFTER_RED_CAPPED_RUN")
    rec("[F5] disclosed builder keeps its lease", V(drop("lease_reclaim"), specs_reseal), "DISCLOSED_LEASE_NOT_RECLAIMED")
    # ---- F6 blast radius
    rec("[F6] blast relabels the BUGFIX as FEATURE", V(body("blast_radius", task_kind="FEATURE", violations=[])), "BLAST_KIND_OR_BASE_UNBOUND")
    rec("[F6] baseline set to the build commit", V(body("blast_radius", baseline_commit=BUILD)), "BASELINE_NOT_LAST_APPROVED")
    def cum_bad(sp):
        i = idx(sp, "blast_radius"); a, r, lease, ts, fn = sp[i]
        def g(E):
            b = fn(E); b["cumulative_counts"] = {**b["cumulative_counts"], "files_touched": 99}; b["violations"] = violations("BUGFIX", b["counts"], b["cumulative_counts"]); return b
        sp[i] = (a, r, lease, ts, g)
    rec("[F6] cumulative counts are not the running sum", V(cum_bad), "CUMULATIVE_SUM_MISMATCH")
    def feature_ci(sp):
        i = idx(sp, "task_open"); a, r, lease, ts, fn = sp[i]; sp[i] = (a, r, lease, ts, lambda E, fn=fn: {**fn(E), "task_kind": "FEATURE"})
        i = idx(sp, "blast_radius"); a, r, lease, ts, fn = sp[i]
        def g(E, fn=fn):
            b = fn(E); c = {**b["counts"], "ci_config_touched": 1}
            return {**b, "task_kind": "FEATURE", "counts": c, "cumulative_counts": c, "violations": violations("FEATURE", c, c)}
        sp[i] = (a, r, lease, ts, g)
    rec("[F6] FEATURE task edits CI config (baseline rule for all kinds)", V(feature_ci), "BLAST_POLICY_HOLD")
    prior_blast = ("blast_radius", "GATE", None, 1795953110000, lambda E: {"commit": BUILD, "base_commit": BASE, "baseline_commit": BASE, "prev_blast_seq": None,
        "task_kind": "BUGFIX", "fingerprinter_version": "fp.v0.3", "rule_version": "blast.v0.3", "counts": counts(files_touched=1, lines_added=5),
        "cumulative_counts": counts(files_touched=1, lines_added=5), "violations": []})
    rec("[F6] earlier unapproved blast skipped in the running sum", V(insert_before("blast_radius", prior_blast)), "PREV_BLAST_SKIPPED")
    def chained(sp):
        sp.insert(idx(sp, "blast_radius"), prior_blast); i = idx(sp, "blast_radius", 1); a, r, lease, ts, fn = sp[i]
        def g(E, fn=fn):
            b = fn(E); p = last(E, "blast_radius")
            cum = {k: b["counts"][k] + p["body"]["cumulative_counts"][k] for k in KEYS}
            return {**b, "prev_blast_seq": p["seq"], "cumulative_counts": cum, "violations": violations("BUGFIX", b["counts"], cum)}
        sp[i] = (a, r, lease, ts, g)
    rec("[F6] running sum over two unapproved blasts (no false hold on net reverts)", V(chained), False)
    # ---- F7 determinism
    rec("[F7] fewer reruns than sealed", V(body("tests_run", 1, reruns=1)), "RERUNS_BELOW_SEALED")
    rec("[F7] run tree differs from the build commit tree", V(body("tests_run", 1, tree="8" * 40)), "TESTS_RUN_TREE_MISMATCH")
    rec("[F7] seed changed between runs", V(body("tests_run", 1, seed=7)), "RUNNER_ENV_CHANGED")
    def clock_in_code(sp):
        i = idx(sp, "blast_radius"); a, r, lease, ts, fn = sp[i]
        def g(E, fn=fn):
            b = fn(E); c = {**b["counts"], "wall_clock_reads_added": 1}; return {**b, "counts": c, "cumulative_counts": c, "violations": violations("BUGFIX", c, c)}
        sp[i] = (a, r, lease, ts, g)
    rec("[F7] bugfix adds a wall-clock read in the code under test", V(clock_in_code), "BLAST_POLICY_HOLD")
    # ---- F8 stub
    rec("[F8] base run mounted a different stub", V(body("tests_run", 0, stub_sha256="f" * 64)), "STUB_NOT_THE_SEALED_STUB")
    rec("[F8] stub raises or asserts", V(body("tests_sealed", 0, stub_raise_or_assert_count=1)), "STUB_RAISES_OR_ASSERTS")
    rec("[F8] build run claims a stub", V(body("tests_run", 1, stub_sha256=sha(b"EXAMPLE declared stub"))), "STUB_ON_BUILD_RUN")
    rec("[F8] adequacy review did not check the stub", V(body("adequacy_review", stub_checked=False)), "ADEQUACY_NOT_PASS")
    # ---- F9 leases and time
    rec("[F9] submit after the lease expired", V(body("lease_grant", 0, expires_at_ms=1795952300000)), "STALE_LEASE")
    rec("[F9] submit with another lease token", V(body("submit_result", lease_token_id="LT-0000000000000099")), "NO_ACTIVE_LEASE")
    def back_ts(sp):
        i = idx(sp, "gate_decision"); a, r, lease, ts, fn = sp[i]; sp[i] = (a, r, lease, 1795950000001, fn)
    rec("[F9] timestamp goes backwards", V(back_ts), "TS_NOT_MONOTONE")
    # ---- generic
    rec("float anywhere rejected", check_chain(lines[:3] + [lines[3].replace('"seed":20261129', '"seed":20261129.0')]), "float")
    m = [json.loads(x) for x in lines]; m[14]["body"]["counts"]["lines_added"] += 1
    rec("edited counts break the signature", check_chain([json.dumps(x) for x in m]), "signature")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        for x in E: Ed25519PublicKey.from_public_bytes(bytes.fromhex(x["key_id"][8:])).verify(bytes.fromhex(x["sig"]), unsigned_bytes(x))
        a = [x for x in E if x["entry_type"] == "approval"][0]["body"]["webauthn"]
        Ed25519PublicKey.from_public_bytes(ed_pub(OWNER_SEED)).verify(ub64(a["signature"]), ub64(a["authenticator_data"]) + hashlib.sha256(ub64(a["client_data_json"])).digest())
        rec("cross-check role and owner signatures with an independent Ed25519 library (if present)", [], False)
    except ImportError: print("SKIP independent Ed25519 cross-check (library not present)")
    print(f"{sum(results)}/{len(results)} checks behaved as expected")
    return all(results)

if __name__ == "__main__":
    if sys.argv[1:] == ["build"]: build()
    sys.exit(0 if check() else 1)
