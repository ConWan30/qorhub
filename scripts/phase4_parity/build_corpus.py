#!/usr/bin/env python3
"""Build the T-0290 common differential corpus manifest from frozen vectors.

Sources (read-only; frozen vectors are never modified):
  docs/specs/v2/vectors/conformance.v2.json   (112 cases)
  docs/specs/v2/vectors/sd_jwt_v1_vectors.json (54 cases)
Total 166 identical positive + rejection cases. Each case records a stable
case_id, the SHA-256 of the canonical JSON of its frozen vector row
(input digest), and the exact expected verdict string every backend must
reproduce. Regenerate with: python3 scripts/phase4_parity/build_corpus.py
"""
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "tests" / "phase4_parity" / "corpus_manifest.json"
SDJWT_PASS = "SDJWT_DISCLOSED_CLAIMS_CHECKED"


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def digest(obj) -> str:
    return hashlib.sha256(canon(obj)).hexdigest()


def main() -> int:
    cases = []
    conf = json.loads((ROOT / "docs/specs/v2/vectors/conformance.v2.json")
                      .read_text(encoding="utf-8"))
    for v in conf["vectors"]:
        expect = v.get("expect") or {}
        verdict = expect.get("kernel_verdict", "PASS")
        cases.append({
            "case_id": "conf:" + v["id"],
            "source": "docs/specs/v2/vectors/conformance.v2.json",
            "source_name": v["name"],
            "category": v["category"],
            "input_sha256": digest(v),
            "expected_verdict": verdict,
        })
    sd = json.loads((ROOT / "docs/specs/v2/vectors/sd_jwt_v1_vectors.json")
                    .read_text(encoding="utf-8"))
    for v in sd["vectors"]:
        verdict = SDJWT_PASS if v["expect"] == "PASS" else v["expect"]
        cases.append({
            "case_id": "sdjwt:" + v["name"],
            "source": "docs/specs/v2/vectors/sd_jwt_v1_vectors.json",
            "source_name": v["name"],
            "category": "sd_jwt_v1",
            "input_sha256": digest(v),
            "expected_verdict": verdict,
        })
    ids = [c["case_id"] for c in cases]
    if len(ids) != len(set(ids)):
        print("duplicate case_id in corpus", file=sys.stderr)
        return 1
    manifest = {
        "schema": "qor.phase4_parity.corpus.v1",
        "ticket": "T-0290",
        "spec": "QORHUB_V2_STANDARD.md section 8.2 gate 1",
        "case_count": len(cases),
        "cases": cases,
    }
    manifest["corpus_sha256"] = digest(cases)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(manifest, indent=1, sort_keys=False) + "\n",
                   encoding="utf-8")
    print(f"wrote {OUT} cases={len(cases)} corpus_sha256={manifest['corpus_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
