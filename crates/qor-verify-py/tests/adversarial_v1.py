#!/usr/bin/env python3
"""Wave W5 (W5-SC-01): PyO3 backend driver for qor.adversarial.v1 (36 vectors),
measuring per-vector CPU and Python tracemalloc peak memory budgets.
"""

import importlib.util
import json
import os
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CORPUS_PATH = ROOT / "docs" / "specs" / "v2" / "vectors" / "adversarial.v1.json"


def load_pyo3():
    candidates = [
        ROOT / "target" / "release" / "libqorhub_verify_rs.so",
        ROOT / "target" / "debug" / "libqorhub_verify_rs.so",
        ROOT / "target" / "release" / "libqorhub_verify_rs.dylib",
        ROOT / "target" / "debug" / "libqorhub_verify_rs.dylib",
    ]
    for p in candidates:
        if p.is_file():
            spec = importlib.util.spec_from_file_location("qorhub_verify_rs", str(p))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise FileNotFoundError("libqorhub_verify_rs shared library not built; run cargo build -p qor-verify-py")


def main():
    mod = load_pyo3()
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    vectors = corpus["vectors"]
    assert len(vectors) >= 30

    tracemalloc.start()
    lines = []
    max_cpu = 0
    max_mem = 0
    for vec in vectors:
        single = json.dumps({"schema": "qor.adversarial.v1", "vectors": [vec]}, separators=(",", ":"))
        tracemalloc.reset_peak()
        t0 = time.perf_counter()
        res = mod.run_adversarial_vectors_v1(single)
        cpu_us = int((time.perf_counter() - t0) * 1_000_000)
        _, peak_bytes = tracemalloc.get_traced_memory()

        assert res.get("ok") is True, f"PyO3 vector failed: {res}"
        r = res["results"][0]
        assert r["passed"] is True, f"PyO3 vector failed: {r}"
        assert cpu_us <= r["max_cpu_us"], f"PyO3 cpu budget exceeded on {r['id']}: {cpu_us} > {r['max_cpu_us']}"
        assert peak_bytes <= r["max_mem_bytes"], f"PyO3 mem budget exceeded on {r['id']}: {peak_bytes} > {r['max_mem_bytes']}"
        max_cpu = max(max_cpu, cpu_us)
        max_mem = max(max_mem, peak_bytes)
        lines.append(json.dumps({
            "backend": "pyo3",
            "id": r["id"],
            "name": r["name"],
            "verdict": r["verdict"],
            "error": r["error"],
            "cpu_us": cpu_us,
            "mem_bytes": peak_bytes,
        }))
    tracemalloc.stop()

    out_path = os.environ.get("QOR_ADVERSARIAL_OUT", "").strip()
    if out_path:
        Path(out_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"pyo3 qor.adversarial.v1: {len(vectors)}/{len(vectors)} PASS (max_cpu_us={max_cpu}, max_mem_bytes={max_mem})")


if __name__ == "__main__":
    main()
