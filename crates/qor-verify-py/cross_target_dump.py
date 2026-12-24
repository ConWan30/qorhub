#!/usr/bin/env python3
"""Cross-target differential leg: PyO3 (Python).

Usage: python3 cross_target_dump.py <so_dir> <v2_corpus> <v0_corpus> <jobs_dir>
`so_dir` contains `qorhub_verify_rs.so` (or `.pyd`) built from qor-verify-py.
Prints `<id> <canonical-json>` lines matching the other legs byte-for-byte.
"""

import json
import sys
from pathlib import Path


def canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def main() -> None:
    so_dir, v2_path, v0_path, jobs_dir = sys.argv[1:5]
    sys.path.insert(0, so_dir)
    import qorhub_verify_rs as q

    v2 = Path(v2_path).read_text()
    v0 = Path(v0_path).read_text()
    rd = lambda f: Path(jobs_dir, f).read_text()
    out = lambda i, r: print(f"{i} {canon(r)}")

    out("canonicalize", q.canonicalize_jcs_v2(rd("canon.txt")))

    for i, line in enumerate(l for l in rd("sigvecs.txt").splitlines() if l):
        f = line.split("|")
        out(f"verify{i}", q.verify_signature_v2(int(f[0]), f[1], f[2], f[3], f[4]))

    out("verdict", q.derive_verdict_v2(rd("verdict.json")))
    out("merkle", q.merkle_root_v2(rd("leaves.json")))

    for name in (l for l in rd("names.txt").splitlines() if l):
        out(f"eval:{name}", q.evaluate_vector_v2(name, v2))

    out("run_v2", q.run_conformance_vectors_v2(v2))
    out("run_v0", q.run_conformance_vectors(v0))


if __name__ == "__main__":
    main()
