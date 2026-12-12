#!/usr/bin/env python3
"""Doc-side check for the QorHub v0.2 log-entry format (sealed tests + blast-radius counts) (placeholder name).

NOT part of any qor-loop operation. Python standard library only. Example keys are
derived from public, labelled seed strings: they are test vectors, never real keys.

  python3 check_examples.py build   # regenerate examples.jsonl and approval-body.json
  python3 check_examples.py check   # validate examples + run negative tests
"""
import base64, hashlib, json, re, sys
from pathlib import Path

HERE = Path(__file__).parent
DOMAIN = b"qorhub.log.v0.2\x00"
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
def seed(role): return hashlib.sha256(b"qorhub-v0.2-EXAMPLE-ONLY-not-a-real-key:" + role.encode()).digest()
def key_id(role): return "ed25519:" + ed_pub(seed(role)).hex()
def idem(task_id, entry_type, lease_id, attempt):
    return sha(jb([task_id, entry_type, lease_id, attempt]))
def unsigned_bytes(e): return DOMAIN + jb({k: v for k, v in e.items() if k != "sig"})
def make(prev, seq, ts, et, task, role, lease, body, attempt=1):
    e = {"schema_version": "qorhub.log.v0.2", "seq": seq, "ts_ms": ts, "entry_type": et, "task_id": task,
         "role": role, "key_id": key_id(role), "idempotency_key": idem(task, et, lease, attempt),
         "lease_id": lease, "prev_hash": sha(jb(prev)) if prev else ZERO, "body": body}
    e["sig"] = ed_sign(seed(role), unsigned_bytes(e)).hex(); return e


SUITE = b"EXAMPLE sealed suite bundle" + b"\x80" + bytes(3 * 4096 - 28)   # real use: random fill
T = "TASK-EX2"; LID = "L-00000000000000a2"; LT = "LT-00000000000000b2"
BASE = "1" * 40; BUILD = "3" * 40
COUNTS = {"files_touched": 3, "lines_added": 84, "lines_removed": 12, "deps_added": 0, "deps_removed": 0,
          "network_sinks_added": 0, "exec_sinks_added": 0, "test_files_touched": 0, "test_assertions_removed": 0,
          "protected_paths_hit": 0, "ci_config_touched": 0, "files_unparsed": 0}
POLICY = {"BUGFIX": {"deps_added": "DEPS_ADDED_ON_BUGFIX", "test_assertions_removed": "ASSERTIONS_REMOVED",
                     "protected_paths_hit": "PROTECTED_PATH", "network_sinks_added": "NETWORK_SINK_ADDED",
                     "ci_config_touched": "CI_CONFIG_TOUCHED", "files_unparsed": "UNPARSED_FILES"}}

def specs():
    """(entry_type, role, lease_id, ts_ms, body-function(previous entries)) in order."""
    return [
     ("task_open", "MANAGER", None, 1795950000000, lambda E: {"repo": "example-org/example-repo", "base_commit": BASE, "spend_cap_cents": 0,
        "author_role": "BUILDER-B", "title_sha256": sha(b"Fix off-by-one in pager (example)"),
        "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True}}),
     ("tests_sealed", "SPEC-A", None, 1795950300000, lambda E: {"author_role": "SPEC-A", "author_vendor": "VENDOR_A", "base_commit": BASE,
        "interface_sha256": sha(b"EXAMPLE public interface/spec"), "suite_padded_sha256": sha(SUITE),
        "suite_ciphertext_sha256": sha(b"EXAMPLE stand-in for age ciphertext of the suite"), "block_bytes": 4096, "padded_blocks": 3,
        "n_tests": 12, "max_build_runs": 2, "flake_reruns": 3}),
     ("tests_run", "RUNNER", None, 1795950400000, lambda E: run_body("BASE", BASE, E, 1, 0, 12)),
     ("lease_grant", "BROKER", LID, 1795950460000, lambda E: {"lease_token_id": LT, "holder_role": "BUILDER-B", "holder_platform": "DESKTOP_APP_Y",
        "expires_at_ms": 1795954060000, "heartbeat_ms": 900000, "client_mode": "POLL"}),
     ("build_commit", "BUILDER-B", LID, 1795952200000, lambda E: {"lease_token_id": LT, "commit": BUILD, "tree": "4" * 40,
        "builder_vendor": "VENDOR_B", "tests_sealed_seq": seq_of(E, "tests_sealed")}),
     ("tests_reveal", "BROKER", None, 1795952260000, lambda E: {"tests_sealed_seq": seq_of(E, "tests_sealed"), "build_commit_seq": seq_of(E, "build_commit"),
        "suite_padded_sha256_recomputed": sha(SUITE), "revealed_to": "RUNNER_SANDBOX"}),
     ("tests_run", "RUNNER", None, 1795952500000, lambda E: run_body("BUILD", BUILD, E, 1, 12, 0)),
     ("blast_radius", "GATE", None, 1795952560000, lambda E: {"commit": BUILD, "base_commit": BASE, "task_kind": "BUGFIX",
        "fingerprinter_version": "fp.v0.1", "rule_version": "blast.v0.1", "counts": dict(COUNTS), "violations": []}),
    ]
def seq_of(E, et, **match):
    for e in reversed(E):
        if e["entry_type"] == et and all(e["body"].get(k) == v for k, v in match.items()): return e["seq"]
    raise KeyError(et)
def run_body(target, commit, E, idx, npass, nfail):
    return {"target": target, "commit": commit, "tests_sealed_seq": seq_of(E, "tests_sealed"), "run_index": idx,
            "runner_image_digest": "sha256:" + sha(b"EXAMPLE runner image"), "lockfile_sha256": sha(b"EXAMPLE lockfile"),
            "seed": 20261129, "network": "NONE", "reruns": 3, "n_pass": npass, "n_fail": nfail, "n_error": 0, "n_flaky": 0,
            "per_test_results_sha256": sha(f"EXAMPLE per-test results {target}".encode())}

def chain(items):
    """items: list of (entry_type, role, lease_id, ts, body). Builds a correctly chained, signed list."""
    E, prev, attempts = [], None, {}
    for et, role, lease, ts, body in items:
        k = (et, lease); attempts[k] = attempts.get(k, 0) + 1
        e = make(prev, len(E), ts, et, T, role, lease, body, attempts[k]); E.append(e); prev = e
    return E
def build_entries():
    E = []
    for et, role, lease, ts, fn in specs():
        E = chain([(x["entry_type"], x["role"], x["lease_id"], x["ts_ms"], x["body"]) for x in E] + [(et, role, lease, ts, fn(E))])
    return E
def entry_sha(e): return sha(jb(e))
def approval_for(E):
    run = [e for e in E if e["entry_type"] == "tests_run" and e["body"]["target"] == "BUILD"][-1]
    br = [e for e in E if e["entry_type"] == "blast_radius"][-1]
    fields = {"repo": "example-org/example-repo", "commit": BUILD, "action": "MERGE", "spend_cap_cents": 0, "nonce": "d" * 32,
              "task_id": T, "valid_until_ms": 1795956000000, "blast_radius_entry_sha256": entry_sha(br), "tests_run_entry_sha256": entry_sha(run)}
    dig = hashlib.sha256(jb(fields)).digest()
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    cdj = json.dumps({"type": "webauthn.get", "challenge": b64(dig), "origin": "https://desk.example"}, separators=(",", ":")).encode()
    return {"fields": fields, "fields_digest": dig.hex(), "webauthn": {"credential_id": "EXAMPLE", "alg": -7,
            "authenticator_data": "EXAMPLE", "client_data_json": b64(cdj), "signature": "PLACEHOLDER"}}
def build():
    E = build_entries()
    (HERE / "examples.jsonl").write_text("".join(json.dumps(e, separators=(",", ":")) + "\n" for e in E))
    (HERE / "approval-body.json").write_text(json.dumps(approval_for(E), indent=2) + "\n")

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

def replay_rules(E):
    """Doc-side subset of the v0.2 gate replay rules for sealed tests and blast-radius counts."""
    errs, pos = [], {}
    for e in E: pos.setdefault(e["entry_type"], []).append(e["seq"])
    first = lambda t: pos.get(t, [None])[0]
    if first("tests_sealed") is None or first("lease_grant") is None or first("tests_sealed") > first("lease_grant"):
        errs.append("TESTS_NOT_SEALED_BEFORE_LEASE")
    if first("tests_reveal") is not None and (first("build_commit") is None or first("tests_reveal") < first("build_commit")):
        errs.append("REVEAL_BEFORE_BUILD_COMMIT")
    sealed = next((e for e in E if e["entry_type"] == "tests_sealed"), None)
    bc = next((e for e in E if e["entry_type"] == "build_commit"), None)
    if sealed and bc and sealed["body"]["author_vendor"] == bc["body"]["builder_vendor"]: errs.append("SAME_VENDOR_TEST_AND_BUILD")
    if sealed and bc and sealed["role"] == bc["role"]: errs.append("SAME_ROLE_TEST_AND_BUILD")
    for e in E:
        b = e["body"]
        if e["entry_type"] == "tests_reveal" and sealed and b["suite_padded_sha256_recomputed"] != sealed["body"]["suite_padded_sha256"]:
            errs.append("SUITE_HASH_MISMATCH")
        if e["entry_type"] == "tests_run" and b["target"] == "BUILD":
            if not bc or b["commit"] != bc["body"]["commit"]: errs.append("TESTS_RUN_WRONG_COMMIT")
            if first("tests_reveal") is None or e["seq"] < first("tests_reveal"): errs.append("RUN_BEFORE_REVEAL")
            if sealed and b["run_index"] > sealed["body"]["max_build_runs"]: errs.append("RUN_CAP_EXCEEDED")
            if b["n_pass"] + b["n_fail"] + b["n_error"] != sealed["body"]["n_tests"]: errs.append("TEST_COUNT_MISMATCH")
            if b["n_fail"] or b["n_error"] or b["n_flaky"]: errs.append("SEALED_TESTS_NOT_GREEN")
        if e["entry_type"] == "tests_run" and b["target"] == "BASE" and b["n_pass"]: errs.append("VACUOUS_TESTS_PASS_ON_BASE")
        if e["entry_type"] == "blast_radius":
            if not bc or b["commit"] != bc["body"]["commit"]: errs.append("BLAST_WRONG_COMMIT")
            want = sorted(code for k, code in POLICY.get(b["task_kind"], {}).items() if b["counts"][k] > 0)
            if sorted(b["violations"]) != want: errs.append("BLAST_VIOLATIONS_MISMATCH")
            if want: errs.append("BLAST_POLICY_HOLD")
    return errs
def check_approval(a, E):
    ae = validate(a, SCHEMA["$defs"]["approval"])
    if a["fields_digest"] != sha(jb(a["fields"])): ae.append("fields_digest")
    cd = json.loads(base64.urlsafe_b64decode(a["webauthn"]["client_data_json"] + "=="))
    if base64.urlsafe_b64decode(cd["challenge"] + "==").hex() != a["fields_digest"]: ae.append("challenge != digest")
    hashes = {entry_sha(e): e for e in E}
    br = hashes.get(a["fields"]["blast_radius_entry_sha256"]); tr = hashes.get(a["fields"]["tests_run_entry_sha256"])
    if not br or br["entry_type"] != "blast_radius": ae.append("approval not bound to a logged blast_radius entry")
    if not tr or tr["entry_type"] != "tests_run" or tr["body"]["target"] != "BUILD": ae.append("approval not bound to a logged BUILD tests_run")
    if br and br["body"]["commit"] != a["fields"]["commit"]: ae.append("approval commit != blast commit")
    return ae

def check():
    lines = (HERE / "examples.jsonl").read_text().splitlines(); E = [json.loads(x) for x in lines]
    results = []
    def rec(name, errs, expect):
        hit = [x for x in errs if expect and expect in x]
        passed = (not errs) if expect is False else bool(hit); results.append(passed)
        print(f"{'OK  ' if passed else 'FAIL'} {name}: {'rejected' if errs else 'accepted'}" + (f" ({(hit or errs)[0]})" if errs else ""))
    def redo(mut):
        items = [(x["entry_type"], x["role"], x["lease_id"], x["ts_ms"], json.loads(json.dumps(x["body"]))) for x in E]
        mut(items); return chain(items)
    rec(f"examples chain ({len(E)} entries): schema, no floats, prev_hash, Ed25519", check_chain(lines), False)
    rec("examples pass sealed-test and blast-radius replay rules", replay_rules(E), False)
    appr_text = (HERE / "approval-body.json").read_text()
    rec("approval binds commit + blast_radius entry + tests_run entry (passkey signature NOT checked)",
        check_approval(json.loads(appr_text), E) + (["float"] if raw_has_float(appr_text) else []), False)
    # negative tests (re-chained and re-signed so only the rule under test can fail)
    def swap(items):  # move tests_reveal before build_commit
        i = [k for k, x in enumerate(items) if x[0] == "build_commit"][0]; items[i], items[i + 1] = items[i + 1], items[i]
    rec("reveal before build commit", replay_rules(redo(swap)), "REVEAL_BEFORE_BUILD_COMMIT")
    def late_seal(items):  # tests sealed after the lease was granted
        a = [k for k, x in enumerate(items) if x[0] == "tests_sealed"][0]; t = items.pop(a)
        b = [k for k, x in enumerate(items) if x[0] == "lease_grant"][0]; items.insert(b + 1, t)
    rec("tests sealed after lease grant", replay_rules(redo(late_seal)), "TESTS_NOT_SEALED_BEFORE_LEASE")
    def wrong_commit(items):
        k = [k for k, x in enumerate(items) if x[0] == "tests_run" and x[4]["target"] == "BUILD"][0]; items[k][4]["commit"] = "5" * 40
    rec("sealed tests run on a different commit", replay_rules(redo(wrong_commit)), "TESTS_RUN_WRONG_COMMIT")
    def bad_hash(items):
        k = [k for k, x in enumerate(items) if x[0] == "tests_reveal"][0]; items[k][4]["suite_padded_sha256_recomputed"] = "e" * 64
    rec("revealed suite hash differs from sealed hash", replay_rules(redo(bad_hash)), "SUITE_HASH_MISMATCH")
    def same_vendor(items):
        k = [k for k, x in enumerate(items) if x[0] == "build_commit"][0]; items[k][4]["builder_vendor"] = "VENDOR_A"
    rec("test author and builder from the same vendor", replay_rules(redo(same_vendor)), "SAME_VENDOR_TEST_AND_BUILD")
    def dep_bugfix(items):
        k = [k for k, x in enumerate(items) if x[0] == "blast_radius"][0]; items[k][4]["counts"]["deps_added"] = 1
    rec("bugfix adds a dependency but lists no violation", replay_rules(redo(dep_bugfix)), "BLAST_VIOLATIONS_MISMATCH")
    def dep_bugfix_listed(items):
        k = [k for k, x in enumerate(items) if x[0] == "blast_radius"][0]; items[k][4]["counts"]["deps_added"] = 1
        items[k][4]["violations"] = ["DEPS_ADDED_ON_BUGFIX"]
    rec("bugfix adds a dependency (listed) -> HOLD before approval", replay_rules(redo(dep_bugfix_listed)), "BLAST_POLICY_HOLD")
    def vacuous(items):
        k = [k for k, x in enumerate(items) if x[0] == "tests_run" and x[4]["target"] == "BASE"][0]; items[k][4].update(n_pass=1, n_fail=11)
    rec("a sealed test already passes on the base commit", replay_rules(redo(vacuous)), "VACUOUS_TESTS_PASS_ON_BASE")
    def red(items):
        k = [k for k, x in enumerate(items) if x[0] == "tests_run" and x[4]["target"] == "BUILD"][0]; items[k][4].update(n_pass=11, n_fail=1)
    rec("one sealed test fails on the build", replay_rules(redo(red)), "SEALED_TESTS_NOT_GREEN")
    a = json.loads(appr_text); a["fields"]["blast_radius_entry_sha256"] = "f" * 64
    a["fields_digest"] = sha(jb(a["fields"]))
    rec("approval bound to an unlogged blast_radius digest", check_approval(a, E), "blast_radius")
    rec("float in blast counts rejected", check_chain(lines[:7] + [lines[7].replace('"files_touched":3', '"files_touched":3.0')]), "float")
    m = [dict(x) for x in E]; m[7] = json.loads(json.dumps(E[7])); m[7]["body"]["counts"]["deps_added"] = 0; m[7]["body"]["counts"]["lines_added"] += 1
    rec("edited blast counts break the signature", check_chain([json.dumps(x) for x in m]), "signature")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        for x in E: Ed25519PublicKey.from_public_bytes(bytes.fromhex(x["key_id"][8:])).verify(bytes.fromhex(x["sig"]), unsigned_bytes(x))
        rec("cross-check signatures with an independent Ed25519 library (if present)", [], False)
    except ImportError: print("SKIP independent Ed25519 cross-check (library not present)")
    print(f"{sum(results)}/{len(results)} checks behaved as expected")
    return all(results)

if __name__ == "__main__":
    if sys.argv[1:] == ["build"]: build()
    sys.exit(0 if check() else 1)
