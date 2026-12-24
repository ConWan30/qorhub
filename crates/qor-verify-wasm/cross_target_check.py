#!/usr/bin/env python3
"""Cross-target differential check for the v2 projections (T-0259).

Runs every shared entrypoint across four legs — Rust native, Wasm (Node),
PyO3 (Python), C99 (libqor_core) — over the full `conformance.v2` corpus
(112 vectors, zero skips) plus the `conformance.v0` corpus (34 vectors),
and asserts byte-identical canonical-JSON output per call (zero byte,
digest, error-code, or verdict drift).

Also exercises the Wasm leg's 512 KiB stack on the heaviest signers
(ml-dsa-87, slh-dsa-sha2-256s, mldsa65-ed25519 composite) via
`verify_signature_v2` — a stack overflow traps the Node leg and fails.

Requires: cargo, rustc (wasm32-unknown-unknown target), node, python3, cc.
Exit 0 = PASS, 1 = FAIL, 2 = missing prerequisite.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
V2 = ROOT / "docs" / "specs" / "v2" / "vectors" / "conformance.v2.json"
V0 = ROOT / "ideas" / "agent-hub-contract" / "vectors" / "conformance.v0.json"
CRATE = ROOT / "crates"

SIG_VECTOR_NAMES = [
    "signer_mldsa65-ed25519-sha512_a",
    "signer_ml-dsa-87_a",
    "signer_slh-dsa-sha2-256s_a",
    "signer_ed25519-strict_a",
    "acvp_ml_dsa_65_sigver_tc31",
]


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def cargo(args, **kw):
    r = run(["cargo"] + args, cwd=ROOT, **kw)
    if r.returncode != 0:
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        sys.exit(f"cross_target_check: cargo {' '.join(args)} failed")


def main() -> int:
    for tool in ("cargo", "rustc", "node", "cc", "python3"):
        if not shutil.which(tool):
            print(f"SKIP-PREREQ: {tool} not on PATH")
            return 2

    tmp = Path(tempfile.mkdtemp(prefix="qor-xcheck-"))
    jobs = tmp / "jobs"
    jobs.mkdir()

    # --- shared job inputs -------------------------------------------------
    doc = json.loads(V2.read_text(encoding="utf-8"))
    vectors = {v["name"]: v for v in doc["vectors"]}
    (jobs / "names.txt").write_text(
        "".join(f"{v['name']}\n" for v in doc["vectors"]),
        encoding="utf-8",
    )
    (jobs / "canon.txt").write_text(
        '{"a":1,"\\ud83d\\ude00":{"x":[1,2]},"\\uff5e":true,"m":{"k":[null,false]}}',
        encoding="utf-8",
    )

    ALG_IDS = {
        "ed25519-strict": 0x0001, "ml-dsa-44": 0x0101, "ml-dsa-65": 0x0102,
        "ml-dsa-87": 0x0103, "mldsa65-ed25519-sha512": 0x0201,
        "slh-dsa-sha2-128s": 0x0301, "slh-dsa-sha2-192s": 0x0302,
        "slh-dsa-sha2-256s": 0x0303,
    }
    lines = []
    missing = [n for n in SIG_VECTOR_NAMES if n not in vectors]
    if missing:
        sys.exit(f"cross_target_check: sig vectors missing: {missing}")
    for name in SIG_VECTOR_NAMES:
        v = vectors[name]
        raw_id = v.get("alg_id", ALG_IDS.get(v.get("alg", ""), 0))
        alg_id = int(raw_id, 0) if isinstance(raw_id, str) else int(raw_id)
        ctx = v.get("ctx", "")
        lines.append("|".join([str(alg_id), v["pk"], v["msg"], ctx, v["sig"]]))
    (jobs / "sigvecs.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    (jobs / "verdict.json").write_text(
        '{"honest_limits":"no anchoring quorum was consulted",'
        '"schema":"qor.verdict.v2",'
        '"verdict":"CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED"}',
        encoding="utf-8",
    )

    leaves = [
        hashlib.sha256(f"hop{i}".encode()).hexdigest() for i in range(5)
    ]
    (jobs / "leaves.json").write_text(json.dumps(leaves), encoding="utf-8")

    # --- build the four legs -------------------------------------------------
    cargo(["build", "-p", "qor-verify-wasm", "--release",
           "--example", "cross_target_dump"])
    cargo(["build", "-p", "qor-verify-wasm", "--release",
           "--target", "wasm32-unknown-unknown"])
    cargo(["build", "-p", "qor-verify-py", "--release"])
    cargo(["build", "-p", "qor_core", "--profile", "release-ffi"])

    rust_bin = ROOT / "target" / "release" / "examples" / "cross_target_dump"
    wasm = ROOT / "target" / "wasm32-unknown-unknown" / "release" / "qor_verify_wasm.wasm"
    py_so = ROOT / "target" / "release" / "libqorhub_verify_rs.so"
    liba = ROOT / "target" / "release-ffi" / "libqor_core.a"

    pydir = tmp / "py"
    pydir.mkdir()
    shutil.copy(py_so, pydir / "qorhub_verify_rs.so")

    cb = tmp / "c_dump"
    r = run([
        "cc", "-O2", "-std=c99",
        "-I", str(CRATE / "qor-verify-c" / "include"),
        str(CRATE / "qor-verify-c" / "cross_target_dump.c"),
        str(liba), "-lpthread", "-ldl", "-lm", "-o", str(cb),
    ])
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        sys.exit("cross_target_check: cc link failed")

    # --- run all legs -------------------------------------------------------
    legs = {}
    legs["rust"] = run([str(rust_bin), str(V2), str(V0), str(jobs)])
    legs["wasm"] = run([
        "node", str(CRATE / "qor-verify-wasm" / "cross_target_dump.mjs"),
        str(wasm), str(V2), str(V0), str(jobs),
    ])
    legs["py"] = run([
        "python3", str(CRATE / "qor-verify-py" / "cross_target_dump.py"),
        str(pydir), str(V2), str(V0), str(jobs),
    ])
    legs["c99"] = run([str(cb), str(V2), str(V0), str(jobs)])

    for name, r in legs.items():
        if r.returncode != 0:
            sys.stdout.write(r.stdout)
            sys.stderr.write(r.stderr)
            sys.exit(f"cross_target_check: leg {name} exited {r.returncode}")
        legs[name] = [l for l in r.stdout.splitlines() if l]

    # --- compare --------------------------------------------------------------
    base = legs["rust"]
    mismatches = 0
    for name in ("wasm", "py", "c99"):
        other = legs[name]
        if len(other) != len(base):
            print(f"FAIL: {name} emitted {len(other)} lines vs rust {len(base)}")
            mismatches += 1
            continue
        for a, b in zip(base, other):
            if a != b:
                print(f"FAIL: {name} line drift: {a[:120]} != {b[:120]}")
                mismatches += 1

    n_v2 = sum(1 for l in base if l.startswith("eval:"))
    summary_v2 = next(l for l in base if l.startswith("run_v2 "))[len("run_v2 "):]
    summary_v0 = next(l for l in base if l.startswith("run_v0 "))[len("run_v0 "):]
    s2, s0 = json.loads(summary_v2), json.loads(summary_v0)

    print(f"v2 vectors evaluated per leg: {n_v2} (total={s2['total']} "
          f"passed={s2['passed']} failed={s2['failed']} skipped={s2['skipped']})")
    print(f"v2 drift digest: {s2['digest']}")
    print(f"v0 corpus: total={s0['total']} passed={s0['passed']} "
          f"digest={s0['digest']}")

    if s2["total"] != 112 or s2["failed"] or s2["skipped"]:
        print(f"FAIL: v2 corpus not clean: {s2}")
        mismatches += 1
    if s0["total"] != 34 or s0["failed"]:
        print(f"FAIL: v0 corpus not clean: {s0}")
        mismatches += 1

    if mismatches:
        print(f"FAIL: {mismatches} cross-target drift(s)")
        return 1
    print(f"PASS: rust==wasm==py==c99 byte-identical over "
          f"{len(base)} calls (v2={s2['total']} v0={s0['total']} skipped=0)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
