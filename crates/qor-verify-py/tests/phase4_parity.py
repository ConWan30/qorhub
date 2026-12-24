#!/usr/bin/env python3
"""T-0290 / T-0294 Gate 1 parity adapter (PyO3 backend).

Executes all 166 cases of the common corpus through the built
qorhub_verify_rs extension (112 conformance.v2 via evaluate_vector_v2
and 54 SD-JWT signed-replay fixtures via verify_sd_jwt_v2) and emits
the common JSONL result format.

Usage:
  PHASE4_PARITY_OUT=results/pyo3.jsonl \
  PHASE4_PARITY_SDJWT=results/sdjwt_signed_replay.json \
      python3 crates/qor-verify-py/tests/phase4_parity.py
"""
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import platform
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]


def load_extension():
    try:
        import qorhub_verify_rs
        return qorhub_verify_rs
    except ImportError:
        pass
    target = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    if not target.is_absolute():
        target = ROOT / target
    for profile in ("release", "debug"):
        for name in ("libqorhub_verify_rs.so", "qorhub_verify_rs.dll",
                     "libqorhub_verify_rs.dylib"):
            cand = target / profile / name
            if cand.exists():
                loader = importlib.machinery.ExtensionFileLoader(
                    "qorhub_verify_rs", str(cand))
                spec = importlib.util.spec_from_loader(
                    "qorhub_verify_rs", loader)
                mod = importlib.util.module_from_spec(spec)
                loader.exec_module(mod)
                return mod
    return None


def load_signed_sdjwt():
    env_path = os.environ.get("PHASE4_PARITY_SDJWT")
    if env_path and pathlib.Path(env_path).is_file():
        return json.loads(pathlib.Path(env_path).read_text(encoding="utf-8"))
    proc = subprocess.run(
        ["cargo", "run", "--quiet", "--locked", "-p", "qor-verify-core",
         "--example", "sd_jwt_signed_replay"],
        cwd=str(ROOT), capture_output=True, text=True, check=True,
    )
    return json.loads(proc.stdout)


def output_digest(case_id, verdict, input_sha256):
    return hashlib.sha256(
        f"{case_id}|{verdict}|{input_sha256}".encode()).hexdigest()


def main():
    ext = load_extension()
    if ext is None:
        print("BLOCKED: qorhub_verify_rs extension not built/importable; "
              "build qor-verify-py first (cargo build -p qor-verify-py)",
              file=sys.stderr)
        return 2
    manifest = json.loads(
        (ROOT / "tests/phase4_parity/corpus_manifest.json")
        .read_text(encoding="utf-8"))
    corpus = (ROOT / "docs/specs/v2/vectors/conformance.v2.json") \
        .read_text(encoding="utf-8")
    sd_doc = load_signed_sdjwt()
    sd_by_name = {v["name"]: v for v in sd_doc["vectors"]}
    rows = []
    for case in manifest["cases"]:
        cid = case["case_id"]
        if cid.startswith("conf:"):
            out = ext.evaluate_vector_v2(case["source_name"], corpus)
            verdict = out["actual"]
        elif cid.startswith("sdjwt:"):
            sv = sd_by_name[case["source_name"]]
            out = ext.verify_sd_jwt_v2(
                sv["presentation"],
                sv["issuer_alg_id"],
                sv["issuer_pk_hex"],
                sv["kb_json"],
            )
            verdict = out["code"]
        else:
            raise RuntimeError(f"unknown case prefix: {cid}")
        assert verdict == case["expected_verdict"], (
            f"{cid}: got {verdict!r} != expected {case['expected_verdict']!r}")
        rows.append({
            "case_id": cid,
            "input_sha256": case["input_sha256"],
            "verdict": verdict,
            "output_sha256": output_digest(
                cid, verdict, case["input_sha256"]),
            "status": "ok",
            "reason": "",
        })
    header = {"type": "header", "backend": "pyo3",
              "toolchain": f"python {platform.python_version()} + PyO3",
              "execution": "host interpreter, built extension",
              "corpus_sha256": manifest["corpus_sha256"]}
    out_path = os.environ.get("PHASE4_PARITY_OUT")
    text = "\n".join([json.dumps(header, sort_keys=True)] +
                     [json.dumps(r, sort_keys=True) for r in rows]) + "\n"
    if out_path:
        pathlib.Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(out_path).write_text(text, encoding="utf-8")
    executed = sum(1 for r in rows if r["status"] == "ok")
    print(f"pyo3 backend: {executed}/{len(rows)} executed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
