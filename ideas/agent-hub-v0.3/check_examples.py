#!/usr/bin/env python3
"""Doc-side check for the QorHub v0.3 log-entry format (v4.3 fixes after the adversarial review) (placeholder name).

NOT part of any qor-loop operation. Python standard library only. Example keys are
derived from public, labelled seed strings: they are test vectors, never real keys.

  python3 check_examples.py build   # regenerate examples.jsonl and approval-body.json
  python3 check_examples.py check   # validate examples + run negative tests
"""
import base64, hashlib, json, re, sys
from pathlib import Path

HERE = Path(__file__).parent
DOMAIN = b"qorhub.log.v0.3\x00"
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
def seed(role): return hashlib.sha256(b"qorhub-v0.3-EXAMPLE-ONLY-not-a-real-key:" + role.encode()).digest()
def key_id(role): return "ed25519:" + ed_pub(seed(role)).hex()
def idem(task_id, entry_type, lease_id, attempt):
    return sha(jb([task_id, entry_type, lease_id, attempt]))
def unsigned_bytes(e): return DOMAIN + jb({k: v for k, v in e.items() if k != "sig"})
def make(prev, seq, ts, et, task, role, lease, body, attempt=1):
    e = {"schema_version": "qorhub.log.v0.3", "seq": seq, "ts_ms": ts, "entry_type": et, "task_id": task,
         "role": role, "key_id": key_id(role), "idempotency_key": idem(task, et, lease, attempt),
         "lease_id": lease, "prev_hash": sha(jb(prev)) if prev else ZERO, "body": body}
    e["sig"] = ed_sign(seed(role), unsigned_bytes(e)).hex(); return e



SUITE = b"EXAMPLE sealed suite bundle v0.3" + b"\x80" + bytes(3 * 4096 - 33)   # real use: random fill
T = "TASK-EX3"; LB = "L-00000000000000a3"; LTB = "LT-00000000000000b3"; LR = "L-00000000000000c3"; LTR = "LT-00000000000000d3"
BASE = "1" * 40; BUILD = "3" * 40; BASELINE = "0" * 39 + "9"; REF = "refs/heads/main"
KEYS = ["files_touched", "lines_added", "lines_removed", "deps_added", "deps_removed", "network_sinks_added", "exec_sinks_added",
        "dynamic_dispatch_added", "test_files_touched", "test_assertions_removed", "protected_paths_hit", "ci_config_touched", "files_unparsed"]
def counts(**kw):
    c = {k: 0 for k in KEYS}; c.update(kw); return c
POLICY = {"BUGFIX": {"deps_added": "DEPS_ADDED_ON_BUGFIX", "test_assertions_removed": "ASSERTIONS_REMOVED",
                     "protected_paths_hit": "PROTECTED_PATH", "network_sinks_added": "NETWORK_SINK_ADDED",
                     "exec_sinks_added": "EXEC_SINK_ADDED", "dynamic_dispatch_added": "DYNAMIC_DISPATCH_ADDED",
                     "ci_config_touched": "CI_CONFIG_TOUCHED", "files_unparsed": "UNPARSED_FILES"}}
def violations(kind, c, cum):
    rules = POLICY.get(kind, {})
    out = {code for k, code in rules.items() if c[k] > 0}
    out |= {"CUMULATIVE_" + code for k, code in rules.items() if cum[k] > 0}
    return sorted(out)

def seq_of(E, et, **match):
    for e in reversed(E):
        if e["entry_type"] == et and all(e["body"].get(k) == v for k, v in match.items()): return e["seq"]
    raise KeyError(et)
def run_body(target, commit, E, idx, tag, **kw):
    b = {"target": target, "commit": commit, "tree": ("4" if target == "BUILD" else "2") * 40,
         "code_tokens_sha256": sha(f"EXAMPLE code tokens {commit}".encode()), "tests_sealed_seq": seq_of(E, "tests_sealed"),
         "run_index": idx, "runner_image_digest": "sha256:" + sha(b"EXAMPLE runner image"), "lockfile_sha256": sha(b"EXAMPLE lockfile"),
         "seed": 20261129, "network": "NONE", "clock": "VIRTUAL", "reruns": 3, "n_flaky": 0,
         "per_test_results_sha256": sha(f"EXAMPLE per-test results {tag}".encode())}
    b.update(kw); return b
def entry_sha(e): return sha(jb(e))

def chain(items):
    E, prev, attempts = [], None, {}
    for et, role, lease, ts, body in items:
        k = (et, lease); attempts[k] = attempts.get(k, 0) + 1
        e = make(prev, len(E), ts, et, T, role, lease, body, attempts[k]); E.append(e); prev = e
    return E
def approval_fields(E):
    run = [e for e in E if e["entry_type"] == "tests_run" and e["body"]["target"] == "BUILD"][-1]
    br = [e for e in E if e["entry_type"] == "blast_radius"][-1]; rv = [e for e in E if e["entry_type"] == "reveal"][-1]
    head = E[-1]
    return {"repo": "example-org/example-repo", "commit": BUILD, "action": "MERGE", "spend_cap_cents": 0, "nonce": "d" * 32,
            "task_id": T, "valid_until_ms": 1795956000000, "blast_radius_entry_sha256": entry_sha(br),
            "tests_run_entry_sha256": entry_sha(run), "base_commit": BASE, "target_ref": REF,
            "reveal_entry_sha256": entry_sha(rv), "log_head_seq": head["seq"], "log_head_sha256": entry_sha(head)}
def approval_body(fields):
    dig = hashlib.sha256(jb(fields)).digest()
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    cdj = json.dumps({"type": "webauthn.get", "challenge": b64(dig), "origin": "https://desk.example"}, separators=(",", ":")).encode()
    return {"fields": fields, "fields_digest": dig.hex(), "webauthn": {"credential_id": "EXAMPLE", "alg": -7,
            "authenticator_data": "EXAMPLE", "client_data_json": b64(cdj), "signature": "PLACEHOLDER"}}

def specs():
    c = counts(files_touched=3, lines_added=84, lines_removed=12)
    cum = counts(files_touched=5, lines_added=131, lines_removed=20)
    return [
     ("task_open", "MANAGER", None, 1795950000000, lambda E: {"repo": "example-org/example-repo", "base_commit": BASE, "spend_cap_cents": 0,
        "author_role": "BUILDER-B", "title_sha256": sha(b"Fix off-by-one in pager (example)"),
        "reviewer_rule": {"differ_role": True, "differ_session": True, "differ_vendor": True}}),
     ("tests_sealed", "SPEC-A", None, 1795950300000, lambda E: {"author_role": "SPEC-A", "author_vendor": "VENDOR_A", "base_commit": BASE,
        "interface_sha256": sha(b"EXAMPLE public interface/spec"), "stub_sha256": sha(b"EXAMPLE declared stub"),
        "suite_padded_sha256": sha(SUITE), "suite_ciphertext_sha256": sha(b"EXAMPLE stand-in for age ciphertext of the suite"),
        "block_bytes": 4096, "padded_blocks": 3, "n_tests": 12, "n_new": 9, "n_guard": 3, "suite_wall_clock_reads": 0,
        "max_build_runs": 2, "flake_reruns": 3}),
     ("tests_run", "RUNNER", None, 1795950400000, lambda E: run_body("BASE_WITH_STUB", BASE, E, 1, "base",
        new_pass=0, new_assert_fail=9, new_error=0, guard_pass=3, guard_fail=0, guard_error=0)),
     ("lease_grant", "BROKER", LB, 1795950460000, lambda E: {"lease_token_id": LTB, "holder_role": "BUILDER-B", "holder_platform": "DESKTOP_APP_Y",
        "expires_at_ms": 1795954060000, "heartbeat_ms": 900000, "client_mode": "POLL"}),
     ("build_commit", "BUILDER-B", LB, 1795952200000, lambda E: {"lease_token_id": LTB, "commit": BUILD, "tree": "4" * 40,
        "builder_vendor": "VENDOR_B", "tests_sealed_seq": seq_of(E, "tests_sealed")}),
     ("tests_reveal", "BROKER", None, 1795952260000, lambda E: {"tests_sealed_seq": seq_of(E, "tests_sealed"), "build_commit_seq": seq_of(E, "build_commit"),
        "suite_padded_sha256_recomputed": sha(SUITE), "revealed_to": "RUNNER_SANDBOX"}),
     ("tests_run", "RUNNER", None, 1795952500000, lambda E: run_body("BUILD", BUILD, E, 1, "build1",
        new_pass=9, new_assert_fail=0, new_error=0, guard_pass=3, guard_fail=0, guard_error=0)),
     ("submit_result", "BUILDER-B", LB, 1795952560000, lambda E: {"lease_token_id": LTB, "commit": BUILD,
        "padded_plaintext_sha256": sha(b"EXAMPLE padded author conclusions"), "ciphertext_sha256": sha(b"EXAMPLE author ciphertext"), "padded_bytes": 4096}),
     ("lease_grant", "BROKER", LR, 1795952600000, lambda E: {"lease_token_id": LTR, "holder_role": "REVIEWER-C", "holder_platform": "API_FRAMEWORK_Z",
        "expires_at_ms": 1795956200000, "heartbeat_ms": 900000, "client_mode": "PUSH"}),
     ("review_commit", "REVIEWER-C", LR, 1795953000000, lambda E: {"lease_token_id": LTR, "submit_seq": seq_of(E, "submit_result"),
        "author_ciphertext_sha256": sha(b"EXAMPLE author ciphertext"), "findings_padded_sha256": sha(b"EXAMPLE padded findings"),
        "findings_ciphertext_sha256": sha(b"EXAMPLE findings ciphertext"), "reviewer_vendor": "VENDOR_C"}),
     ("reveal", "BROKER", None, 1795953060000, lambda E: {"submit_seq": seq_of(E, "submit_result"), "review_commit_seq": seq_of(E, "review_commit"),
        "author_padded_sha256_recomputed": sha(b"EXAMPLE padded author conclusions"),
        "findings_padded_sha256_recomputed": sha(b"EXAMPLE padded findings"), "verdict": "PASS", "test_adequacy": "PASS"}),
     ("blast_radius", "GATE", None, 1795953120000, lambda E: {"commit": BUILD, "base_commit": BASE, "baseline_commit": BASELINE,
        "task_kind": "BUGFIX", "fingerprinter_version": "fp.v0.2", "rule_version": "blast.v0.2",
        "counts": dict(c), "cumulative_counts": dict(cum), "violations": violations("BUGFIX", c, cum)}),
     ("gate_decision", "GATE", None, 1795953180000, lambda E: {"decision": "ADVANCE", "reasons": ["ALL_CHECKS_TRUE"], "rule_version": "gate.v0.3",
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

def extends(log, known_seq, known_sha):
    """High-water mark: a log is acceptable only if it contains the head the Desk/owner last signed."""
    return known_seq < len(log) and entry_sha(log[known_seq]) == known_sha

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
    errs = []
    by = lambda t: [e for e in E if e["entry_type"] == t]
    first = lambda t: (by(t) or [{"seq": None}])[0]["seq"]
    sealed = (by("tests_sealed") or [None])[-1]; bc = (by("build_commit") or [None])[0]
    builder_leases = [e for e in by("lease_grant") if bc and e["body"]["holder_role"] == bc["role"]]
    if not sealed or not builder_leases or sealed["seq"] > builder_leases[0]["seq"]: errs.append("TESTS_NOT_SEALED_BEFORE_LEASE")
    if sealed and bc and (sealed["body"]["author_vendor"] == bc["body"]["builder_vendor"] or sealed["role"] == bc["role"]):
        errs.append("TEST_AUTHOR_EQUALS_BUILDER")
    if sealed:
        sb = sealed["body"]
        if sb["n_new"] + sb["n_guard"] != sb["n_tests"]: errs.append("SUITE_CLASS_COUNT_MISMATCH")
        if sb["suite_wall_clock_reads"] != 0: errs.append("WALL_CLOCK_IN_SUITE")
    # 6. vacuity: new tests must fail by assertion against the declared stub; guards pass and do not count
    for e in by("tests_run"):
        b = e["body"]
        if b["target"] == "BASE_WITH_STUB":
            if b["new_pass"]: errs.append("VACUOUS_NEW_TEST_PASSES_ON_BASE")
            if b["new_error"]: errs.append("VACUITY_BY_ERROR_NOT_ASSERTION")
            if b["new_assert_fail"] != sealed["body"]["n_new"]: errs.append("VACUITY_COUNT_MISMATCH")
            if b["guard_pass"] != sealed["body"]["n_guard"]: errs.append("GUARD_FAILS_ON_BASE")
    if first("tests_reveal") is not None and (bc is None or first("tests_reveal") < bc["seq"]): errs.append("REVEAL_BEFORE_BUILD_COMMIT")
    for e in by("tests_reveal"):
        if e["body"]["suite_padded_sha256_recomputed"] != sealed["body"]["suite_padded_sha256"]: errs.append("SUITE_HASH_MISMATCH")
    builds = [e for e in by("tests_run") if e["body"]["target"] == "BUILD"]
    for e in builds:
        b = e["body"]
        if not bc or b["commit"] != bc["body"]["commit"]: errs.append("TESTS_RUN_WRONG_COMMIT")
        if b["run_index"] > sealed["body"]["max_build_runs"]: errs.append("RUN_CAP_EXCEEDED")
        if b["new_pass"] + b["new_assert_fail"] + b["new_error"] != sealed["body"]["n_new"] or \
           b["guard_pass"] + b["guard_fail"] + b["guard_error"] != sealed["body"]["n_guard"]: errs.append("TEST_COUNT_MISMATCH")
    if builds:
        last = builds[-1]["body"]
        if last["new_assert_fail"] or last["new_error"] or last["guard_fail"] or last["guard_error"] or last["n_flaky"]:
            errs.append("SEALED_TESTS_NOT_GREEN")
    # 8. same code tokens, different results -> flaky across runs
    seen = {}
    for e in builds:
        k = e["body"]["code_tokens_sha256"]; r = e["body"]["per_test_results_sha256"]
        if k in seen and seen[k] != r: errs.append("FLAKY_ACROSS_RUNS")
        seen.setdefault(k, r)
    # 3. contest / disclosure
    for e in by("failure_disclosure"):
        prior = [x for x in builds if x["seq"] < e["seq"]]
        if len(prior) < sealed["body"]["max_build_runs"] or not prior or prior[-1]["seq"] != e["body"]["tests_run_seq"]:
            errs.append("DISCLOSURE_BEFORE_RUN_CAP_USED")
        later = [x for x in by("lease_grant") if x["seq"] > e["seq"] and x["body"]["holder_role"] == e["body"]["disclosed_to_role"]]
        resealed = [x for x in by("tests_sealed") if x["seq"] > e["seq"]]
        if later and not any(r["seq"] < later[0]["seq"] for r in resealed): errs.append("DISCLOSED_BUILDER_RELEASED_SAME_SUITE")
    for e in by("test_contest"):
        b = e["body"]
        if b["scope"] == "SUITE" and b["test_id_sha256"] is not None: errs.append("SUITE_CONTEST_NAMES_A_TEST")
        if b["scope"] == "TEST" and not [d for d in by("failure_disclosure") if d["seq"] < e["seq"]]: errs.append("TEST_CONTEST_BEFORE_DISCLOSURE")
        if b["ruling"] in ("TEST_DEFECT", "CODE_DEFECT") and (b["arbiter_role"] is None or b["arbiter_role"] in (sealed["role"], bc["role"] if bc else None)):
            errs.append("RULING_WITHOUT_INDEPENDENT_ARBITER")
    # 7. adequacy by a third role
    rc = (by("review_commit") or [None])[-1]
    for e in by("reveal"):
        if sealed and e["body"]["test_adequacy"] != "PASS": errs.append("TEST_ADEQUACY_NOT_PASS")
    if rc and sealed and rc["role"] in (sealed["role"], bc["role"] if bc else None): errs.append("REVIEWER_NOT_THIRD_ROLE")
    # 4. blast counts: per-task and cumulative since last approved baseline
    for e in by("blast_radius"):
        b = e["body"]
        if not bc or b["commit"] != bc["body"]["commit"]: errs.append("BLAST_WRONG_COMMIT")
        want = violations(b["task_kind"], b["counts"], b["cumulative_counts"])
        if b["violations"] != want: errs.append("BLAST_VIOLATIONS_MISMATCH")
        if want: errs.append("BLAST_POLICY_HOLD")
        if any(b["cumulative_counts"][k] < b["counts"][k] for k in KEYS): errs.append("CUMULATIVE_BELOW_TASK")
    # 1 + 5c. approval bindings and advance
    for e in by("approval"):
        a = e["body"]; f = a["fields"]
        if a["fields_digest"] != sha(jb(f)): errs.append("APPROVAL_DIGEST")
        cd = json.loads(base64.urlsafe_b64decode(a["webauthn"]["client_data_json"] + "=="))
        if base64.urlsafe_b64decode(cd["challenge"] + "==").hex() != a["fields_digest"]: errs.append("APPROVAL_CHALLENGE")
        hashes = {entry_sha(x): x for x in E if x["seq"] < e["seq"]}
        def bound(key, et): x = hashes.get(f[key]); return x is not None and x["entry_type"] == et
        if not bound("blast_radius_entry_sha256", "blast_radius"): errs.append("APPROVAL_BLAST_UNBOUND")
        if not bound("tests_run_entry_sha256", "tests_run"): errs.append("APPROVAL_TESTS_RUN_UNBOUND")
        if not bound("reveal_entry_sha256", "reveal"): errs.append("APPROVAL_REVEAL_UNBOUND")
        if not extends(E, f["log_head_seq"], f["log_head_sha256"]) or f["log_head_seq"] != e["seq"] - 1: errs.append("APPROVAL_LOG_HEAD_MISMATCH")
        if bc and f["commit"] != bc["body"]["commit"]: errs.append("APPROVAL_WRONG_COMMIT")
        if sealed and f["base_commit"] != sealed["body"]["base_commit"]: errs.append("APPROVAL_WRONG_BASE")
    nonces = [x["body"]["fields"]["nonce"] for x in by("approval")]
    if len(nonces) != len(set(nonces)): errs.append("APPROVAL_REUSE")
    for e in by("advance"):
        b = e["body"]; ap = next((x for x in E if x["seq"] == b["approval_seq"] and x["entry_type"] == "approval"), None)
        if not ap: errs.append("ADVANCE_WITHOUT_APPROVAL"); continue
        f = ap["body"]["fields"]
        if b["target_ref"] != f["target_ref"]: errs.append("ADVANCE_WRONG_REF")
        if b["target_head_before"] != f["base_commit"]: errs.append("TARGET_MOVED")
        if b["merged_commit"] != f["commit"]: errs.append("ADVANCE_WRONG_COMMIT")
    return errs

def check():
    lines = (HERE / "examples.jsonl").read_text().splitlines(); E = [json.loads(x) for x in lines]
    results = []
    def rec(name, errs, expect):
        hit = [x for x in errs if expect and expect in x]
        passed = (not errs) if expect is False else bool(hit); results.append(passed)
        print(f"{'OK  ' if passed else 'FAIL'} {name}: {'rejected' if errs else 'accepted'}" + (f" ({(hit or errs)[0]})" if errs else ""))
    def variant(edit_spec):
        sp = specs(); edit_spec(sp); return build_from(sp)
    def body_edit(et, n, **kw):  # wrap the nth spec of type et so its body gets kw applied (body is rebuilt, re-chained, re-signed)
        def f(sp):
            idx = [i for i, x in enumerate(sp) if x[0] == et][n]; et_, role, lease, ts, fn = sp[idx]
            sp[idx] = (et_, role, lease, ts, lambda E, fn=fn: {**fn(E), **kw})
        return f
    def full(E):  # replay only runs on a log that passed the chain/schema check (fail closed)
        errs = check_chain([json.dumps(x, separators=(",", ":")) for x in E]); return errs or replay_rules(E)
    rec(f"examples chain ({len(E)} entries): schema, no floats, prev_hash, Ed25519", check_chain(lines), False)
    rec("examples pass all v0.3 replay rules", replay_rules(E), False)
    # 1. target branch / base / reveal binding
    rec("[1] target moved before merge", full(variant(body_edit("advance", 0, target_head_before="6" * 40))), "TARGET_MOVED")
    rec("[1] advance onto a different branch", full(variant(body_edit("advance", 0, target_ref="refs/heads/other"))), "ADVANCE_WRONG_REF")
    def no_ref(sp):
        idx = [i for i, x in enumerate(sp) if x[0] == "approval"][0]; et, role, lease, ts, fn = sp[idx]
        def g(E):
            f = approval_fields(E); f.pop("target_ref"); return approval_body(f)
        sp[idx] = (et, role, lease, ts, g)
    rec("[1] approval without target_ref", full(variant(no_ref)), "missing target_ref")
    def bad_reveal(sp):
        idx = [i for i, x in enumerate(sp) if x[0] == "approval"][0]; et, role, lease, ts, fn = sp[idx]
        sp[idx] = (et, role, lease, ts, lambda E: approval_body({**approval_fields(E), "reveal_entry_sha256": "e" * 64}))
    rec("[1] approval bound to an unlogged reveal", full(variant(bad_reveal)), "APPROVAL_REVEAL_UNBOUND")
    # 3. contest / disclosure
    def contest(scope, tid, ruling="PENDING", arb=None, after_disclosure=False, extra_run=False, release=False):
        def f(sp):
            i = [k for k, x in enumerate(sp) if x[0] == "tests_run"][-1] + 1
            ins = []
            if extra_run:
                ins.append(("tests_run", "RUNNER", None, 1795952520000, lambda E: run_body("BUILD", BUILD, E, 2, "build2",
                    new_pass=8, new_assert_fail=1, new_error=0, guard_pass=3, guard_fail=0, guard_error=0, code_tokens_sha256=sha(b"EXAMPLE code tokens v2"))))
            if after_disclosure:
                ins.append(("failure_disclosure", "BROKER", None, 1795952530000, lambda E: {"tests_run_seq": [x for x in E if x["entry_type"] == "tests_run"][-1]["seq"],
                    "disclosed_to_role": "BUILDER-B", "failing_ids_sha256": sha(b"EXAMPLE failing ids"), "n_failing": 1, "failure_text_sha256": sha(b"EXAMPLE failure text")}))
            ins.append(("test_contest", "BUILDER-B", None, 1795952540000, lambda E: {"scope": scope, "tests_run_seq": [x for x in E if x["entry_type"] == "tests_run"][-1]["seq"],
                "test_id_sha256": tid, "filed_by_role": "BUILDER-B", "ruling": ruling, "arbiter_role": arb}))
            if release:
                ins.append(("lease_grant", "BROKER", "L-00000000000000e3", 1795952545000, lambda E: {"lease_token_id": "LT-00000000000000f3", "holder_role": "BUILDER-B",
                    "holder_platform": "DESKTOP_APP_Y", "expires_at_ms": 1795956000000, "heartbeat_ms": 900000, "client_mode": "POLL"}))
            sp[i:i] = ins
        return f
    rec("[3] suite-level contest by tests_run seq (no test named)", replay_rules(variant(contest("SUITE", None))), False)
    rec("[3] builder names a test before any disclosure", replay_rules(variant(contest("TEST", "a" * 64))), "TEST_CONTEST_BEFORE_DISCLOSURE")
    rec("[3] disclosure while runs remain", replay_rules(variant(contest("TEST", "a" * 64, after_disclosure=True))), "DISCLOSURE_BEFORE_RUN_CAP_USED")
    rec("[3] disclosure after the run cap is used, then test-level contest", 
        [x for x in replay_rules(variant(contest("TEST", "a" * 64, ruling="TEST_DEFECT", arb="ARBITER-D", after_disclosure=True, extra_run=True)))
         if x not in ("SEALED_TESTS_NOT_GREEN",)], False)
    rec("[3] ruling by the test author instead of an arbiter",
        replay_rules(variant(contest("SUITE", None, ruling="CODE_DEFECT", arb="SPEC-A"))), "RULING_WITHOUT_INDEPENDENT_ARBITER")
    rec("[3] disclosed builder re-leased on the same suite",
        replay_rules(variant(contest("TEST", "a" * 64, after_disclosure=True, extra_run=True, release=True))), "DISCLOSED_BUILDER_RELEASED_SAME_SUITE")
    # 4. task splitting / dynamic dispatch
    def blast(c_kw, cum_kw, listed=None):
        def f(sp):
            idx = [i for i, x in enumerate(sp) if x[0] == "blast_radius"][0]; et, role, lease, ts, fn = sp[idx]
            def g(E):
                b = fn(E); b["counts"].update(c_kw); b["cumulative_counts"].update(cum_kw)
                b["violations"] = violations("BUGFIX", b["counts"], b["cumulative_counts"]) if listed is None else listed; return b
            sp[idx] = (et, role, lease, ts, g)
        return f
    rec("[4] split change: task diff clean, cumulative adds a dependency", replay_rules(variant(blast({}, {"deps_added": 1}))), "BLAST_POLICY_HOLD")
    rec("[4] cumulative violation not listed", replay_rules(variant(blast({}, {"deps_added": 1}, listed=[]))), "BLAST_VIOLATIONS_MISMATCH")
    rec("[4] dynamic dispatch added on a bugfix", replay_rules(variant(blast({"dynamic_dispatch_added": 1}, {"dynamic_dispatch_added": 1}))), "BLAST_POLICY_HOLD")
    rec("[4] cumulative counts smaller than the task's own", replay_rules(variant(blast({}, {"files_touched": 1}))), "CUMULATIVE_BELOW_TASK")
    # 5. idempotency / lease token / fork
    d1 = json.loads(lines[1]); d1["idempotency_key"] = E[0]["idempotency_key"]; d1.pop("sig")
    d1["sig"] = ed_sign(seed(d1["role"]), unsigned_bytes(d1)).hex()
    rec("[5a] duplicate idempotency_key in the log -> HOLD", check_chain([lines[0], json.dumps(d1)]), "duplicate idempotency_key")
    m = json.loads([l for l in lines if '"entry_type":"submit_result"' in l][0]); m["body"].pop("lease_token_id")
    rec("[5b] submit_result without lease_token_id", validate(m, SCHEMA), "missing lease_token_id")
    ap = [e for e in E if e["entry_type"] == "approval"][0]["body"]["fields"]
    fork = variant(body_edit("blast_radius", 0, fingerprinter_version="fp.v0.9"))[:ap["log_head_seq"] + 1]
    rec("[5c] forked log does not contain the approved head", [] if extends(fork, ap["log_head_seq"], ap["log_head_sha256"]) else ["FORK_DETECTED"], "FORK_DETECTED")
    rec("[5c] original log extends the approved head", [] if extends(E, ap["log_head_seq"], ap["log_head_sha256"]) else ["FORK_DETECTED"], False)
    # 6. vacuity
    rec("[6] new test errors on base (import error) instead of failing an assertion",
        replay_rules(variant(body_edit("tests_run", 0, new_assert_fail=8, new_error=1))), "VACUITY_BY_ERROR_NOT_ASSERTION")
    rec("[6] new test already passes on base", replay_rules(variant(body_edit("tests_run", 0, new_assert_fail=8, new_pass=1))), "VACUOUS_NEW_TEST_PASSES_ON_BASE")
    rec("[6] guard tests passing on base are allowed and not counted", replay_rules(E), False)
    rec("[6] class counts do not add up", replay_rules(variant(body_edit("tests_sealed", 0, n_guard=4))), "SUITE_CLASS_COUNT_MISMATCH")
    # 7. adequacy
    rec("[7] reviewer logs test_adequacy UNKNOWN", replay_rules(variant(body_edit("reveal", 0, test_adequacy="UNKNOWN"))), "TEST_ADEQUACY_NOT_PASS")
    def reviewer_is_author(sp):
        for i, x in enumerate(sp):
            if x[0] == "review_commit": sp[i] = (x[0], "SPEC-A", x[2], x[3], x[4])
    rec("[7] reviewer is the test author's role", replay_rules(variant(reviewer_is_author)), "REVIEWER_NOT_THIRD_ROLE")
    # 8. flaky / clock
    def rerun_same(sp):
        i = [k for k, x in enumerate(sp) if x[0] == "tests_run"][-1] + 1
        sp.insert(i, ("tests_run", "RUNNER", None, 1795952520000, lambda E: run_body("BUILD", BUILD, E, 2, "build1-different",
            new_pass=9, new_assert_fail=0, new_error=0, guard_pass=3, guard_fail=0, guard_error=0)))
    rec("[8] two runs on the same code tokens disagree", replay_rules(variant(rerun_same)), "FLAKY_ACROSS_RUNS")
    rec("[8] suite reads the wall clock", replay_rules(variant(body_edit("tests_sealed", 0, suite_wall_clock_reads=1))), "WALL_CLOCK_IN_SUITE")
    m = json.loads([l for l in lines if '"target":"BUILD"' in l][0]); m["body"]["clock"] = "WALL"
    rec("[8] runner without the virtual clock", validate(m, SCHEMA), "clock")
    # generic
    rec("float anywhere rejected", check_chain(lines[:2] + [lines[2].replace('"seed":20261129', '"seed":20261129.0')]), "float")
    m = [json.loads(x) for x in lines]; m[11]["body"]["counts"]["lines_added"] += 1
    rec("edited counts break the signature", check_chain([json.dumps(x) for x in m]), "signature")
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
