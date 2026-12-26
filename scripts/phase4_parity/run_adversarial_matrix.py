#!/usr/bin/env python3
"""Wave W5 (W5-SC-01): 6-backend differential matrix runner & comparator for
`docs/specs/v2/vectors/adversarial.v1.json` (`qor.adversarial.v1`).

Executes all 6 QorHub targets (Rust, Wasm, PyO3, C99, RV64IM, Go) and asserts:
1. Every backend evaluates 100% of the corpus (36/36 vectors).
2. Every backend emits the exact identical `(VerdictCode, VerifyError)` pair
   for every vector ID (`ADV-001`..`ADV-036`).
3. Per-vector CPU (`cpu_us <= max_cpu_us`) and per-vector measured memory
   (`mem_bytes <= max_mem_bytes`) budgets pass across all 6 backends.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CORPUS_PATH = ROOT / "docs" / "specs" / "v2" / "vectors" / "adversarial.v1.json"
WASM_GEN_PATH = ROOT / "web" / "check" / "generated" / "qor-verify-wasm.js"
BACKENDS = ("rust", "wasm", "pyo3", "c99", "rv64im", "go")


def run_cmd(cmd, cwd, env):
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=300)
    if proc.returncode != 0:
        sys.stderr.write(f"FAILED cmd: {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}\n")
        sys.exit(1)
    return proc


def load_jsonl(path):
    rows = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        rows[rec["id"]] = rec
    return rows


def main():
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    vectors = corpus["vectors"]
    expected = {
        v["id"]: (
            v["expect"]["verdict"],
            v["expect"]["error"],
            v["expect"]["max_cpu_us"],
            v["expect"]["max_mem_bytes"],
        )
        for v in vectors
    }

    base_env = {
        **os.environ,
        "OPENSSL_DIR": "/usr",
        "OPENSSL_LIB_DIR": "/usr/lib/x86_64-linux-gnu",
        "OPENSSL_INCLUDE_DIR": "/usr/include",
    }

    with tempfile.TemporaryDirectory(prefix="qor_adv_w5_") as tmp:
        tmp_dir = Path(tmp)
        results = {}

        # 1. Rust
        out_rust = tmp_dir / "rust.jsonl"
        run_cmd(
            ["cargo", "test", "--locked", "-p", "qor-verify-core", "--test", "adversarial_v1"],
            ROOT, {**base_env, "QOR_ADVERSARIAL_OUT": str(out_rust)},
        )
        results["rust"] = load_jsonl(out_rust)

        # 2. Wasm (auto-build web/check/generated/qor-verify-wasm.js if absent on a fresh checkout)
        if not WASM_GEN_PATH.is_file():
            run_cmd(["bash", str(ROOT / "scripts/build_check_page.sh")], ROOT, base_env)
        out_wasm = tmp_dir / "wasm.jsonl"
        run_cmd(
            ["node", str(ROOT / "scripts/phase4_parity/wasm_adversarial_adapter.mjs")],
            ROOT, {**base_env, "QOR_ADVERSARIAL_OUT": str(out_wasm)},
        )
        results["wasm"] = load_jsonl(out_wasm)

        # 3. PyO3 (compiled libqorhub_verify_rs.so)
        out_pyo3 = tmp_dir / "pyo3.jsonl"
        run_cmd(["cargo", "build", "--locked", "-p", "qor-verify-py"], ROOT, base_env)
        run_cmd(
            [sys.executable, str(ROOT / "crates/qor-verify-py/tests/adversarial_v1.py")],
            ROOT, {**base_env, "QOR_ADVERSARIAL_OUT": str(out_pyo3)},
        )
        results["pyo3"] = load_jsonl(out_pyo3)

        # 4. C99 FFI
        out_c99 = tmp_dir / "c99.jsonl"
        run_cmd(
            ["cargo", "test", "--locked", "-p", "qor_core", "--test", "adversarial_v1"],
            ROOT, {**base_env, "QOR_ADVERSARIAL_OUT": str(out_c99)},
        )
        results["c99"] = load_jsonl(out_c99)

        # 5. RV64IM no_alloc C ABI
        out_rv64im = tmp_dir / "rv64im.jsonl"
        run_cmd(
            ["cargo", "test", "--locked", "-p", "qor-verify-rv64im", "--test", "adversarial_v1"],
            ROOT, {**base_env, "QOR_ADVERSARIAL_OUT": str(out_rv64im)},
        )
        results["rv64im"] = load_jsonl(out_rv64im)

        # 6. Go cleanroom
        out_go = tmp_dir / "go.jsonl"
        run_cmd(
            ["go", "test", "-run", "TestWaveW5AdversarialV1", "."],
            ROOT / "verifiers/go-cleanroom", {**base_env, "QOR_ADVERSARIAL_OUT": str(out_go)},
        )
        results["go"] = load_jsonl(out_go)

        # Differential comparison + per-vector CPU & memory budget enforcement
        mismatches = []
        for vid, (exp_v, exp_e, max_cpu, max_mem) in expected.items():
            pairs = {}
            for b in BACKENDS:
                rec = results[b].get(vid)
                if rec is None:
                    mismatches.append(f"{vid} missing on backend {b}")
                    continue
                pair = (rec["verdict"], rec["error"])
                pairs[b] = pair
                if pair != (exp_v, exp_e):
                    mismatches.append(f"{vid} on {b}: got {pair} want {(exp_v, exp_e)}")
                cpu_us = rec.get("cpu_us")
                mem_bytes = rec.get("mem_bytes")
                if not isinstance(cpu_us, int) or cpu_us < 0 or cpu_us > max_cpu:
                    mismatches.append(f"{vid} on {b}: cpu_us {cpu_us} > budget {max_cpu}")
                if not isinstance(mem_bytes, int) or mem_bytes < 0 or mem_bytes > max_mem:
                    mismatches.append(f"{vid} on {b}: mem_bytes {mem_bytes} > budget {max_mem}")
            if len(set(pairs.values())) != 1:
                mismatches.append(f"{vid} cross-backend drift: {pairs}")

        summary = {
            "schema": "qor.adversarial.v1",
            "vectors": len(vectors),
            "backends": {
                b: {
                    "matched": len(results[b]),
                    "total": len(vectors),
                    "max_cpu_us": max((r.get("cpu_us", 0) for r in results[b].values()), default=0),
                    "max_mem_bytes": max((r.get("mem_bytes", 0) for r in results[b].values()), default=0),
                }
                for b in BACKENDS
            },
            "mismatches": len(mismatches),
            "status": "PASS" if not mismatches else "FAIL",
        }
        print(json.dumps(summary, indent=2))
        if mismatches:
            for m in mismatches:
                sys.stderr.write(f"MISMATCH: {m}\n")
            sys.exit(1)


if __name__ == "__main__":
    main()
