#!/usr/bin/env python3
"""T-0290 differential parity comparator (Standard section 8.2 gate 1).

Ingests one JSONL result file per backend and compares every case against
tests/phase4_parity/corpus_manifest.json and across backends.

Result file format (JSONL):
  line 1: {"type":"header","backend":str,"toolchain":str,
           "execution":str,"corpus_sha256":str}
  rows:   {"case_id":str,"input_sha256":str,"verdict":str,
           "output_sha256":str,"status":"ok"|"unsupported"|"skipped",
           "reason":str (required unless status == "ok")}

output_sha256 must equal sha256("case_id|verdict|input_sha256").

Exit is nonzero on ANY of: absent required backend, empty --require,
invalid manifest (not an object, fewer than 150 cases, case_count
mismatch, duplicate/empty/non-string case_id, corpus_sha256 that does
not recompute from the cases), corpus/input/output digest mismatch,
missing case, duplicate case, unknown case, skipped, unsupported,
verdict != expected, divergent verdicts across backends, malformed or
non-object JSONL lines, wrongly typed row/header fields, or a header
whose execution/toolchain is empty, not a string, a placeholder, or a
host-only label (host projection, host smoke, not executed). There is
no partial pass: a backend that cannot execute a case fails the gate
until the missing feature lands (documented per backend in README.md).

Usage:
  compare.py --manifest tests/phase4_parity/corpus_manifest.json \
      --require rust-x86_64,rust-aarch64,wasm32,pyo3,python,c99,rv64im \
      results/*.jsonl
"""
import argparse
import hashlib
import json
import pathlib
import sys

MIN_CASES = 150
# Substrings that mark a header as placeholder or host-only evidence.
NON_EXECUTED_MARKERS = (
    "record at run time",
    "not executed",
    "host smoke",
    "host projection",
    "host-only",
    "host only",
    "placeholder",
)


def output_digest(case_id, verdict, input_sha256):
    return hashlib.sha256(
        f"{case_id}|{verdict}|{input_sha256}".encode()).hexdigest()


def corpus_digest(cases):
    """Exact canonical formula from build_corpus.py: digest(cases)."""
    return hashlib.sha256(json.dumps(
        cases, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()


def is_nonempty_str(value):
    return isinstance(value, str) and value != ""


def validate_manifest(manifest):
    """Return (problems, cases_by_id). Fail closed on any shape drift."""
    problems = []
    if not isinstance(manifest, dict):
        return (["manifest: not a JSON object"], {})
    cases = manifest.get("cases")
    if not isinstance(cases, list):
        return (["manifest: cases is not a list"], {})
    if len(cases) < MIN_CASES:
        problems.append(
            f"manifest: {len(cases)} cases < {MIN_CASES} required")
    count = manifest.get("case_count")
    if type(count) is not int:  # noqa: E721 - reject bool-as-int
        problems.append(f"manifest: case_count not an integer ({count!r})")
    elif count != len(cases):
        problems.append(
            f"manifest: case_count {count} != len(cases) {len(cases)}")
    by_id = {}
    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            problems.append(f"manifest: case #{idx} is not an object")
            continue
        cid = case.get("case_id")
        if not is_nonempty_str(cid):
            problems.append(
                f"manifest: case #{idx} case_id not a non-empty string")
            continue
        if cid in by_id:
            problems.append(f"manifest: duplicate case_id {cid}")
            continue
        for field in ("input_sha256", "expected_verdict"):
            if not is_nonempty_str(case.get(field)):
                problems.append(
                    f"manifest: {cid} {field} not a non-empty string")
        by_id[cid] = case
    try:
        recomputed = corpus_digest(cases)
    except (TypeError, ValueError) as exc:
        problems.append(f"manifest: cases not canonicalizable: {exc}")
    else:
        if manifest.get("corpus_sha256") != recomputed:
            problems.append(
                "manifest: corpus_sha256 does not match cases "
                f"({manifest.get('corpus_sha256')!r} != {recomputed})")
    return problems, by_id


def load_results(path):
    """Return (header, rows, problems). Non-object lines are problems."""
    problems = []
    lines = [ln for ln in pathlib.Path(path).read_text(
        encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        raise ValueError(f"{path}: empty result file")
    parsed = []
    for lineno, ln in enumerate(lines, start=1):
        try:
            value = json.loads(ln)
        except ValueError as exc:
            problems.append(f"{path}: line {lineno} invalid JSON: {exc}")
            parsed.append(None)
            continue
        if not isinstance(value, dict):
            problems.append(
                f"{path}: line {lineno} is not a JSON object "
                f"({type(value).__name__})")
            parsed.append(None)
            continue
        parsed.append(value)
    return parsed[0], parsed[1:], problems


def check_evidence_field(backend, header, field, problems):
    value = header.get(field)
    if not is_nonempty_str(value):
        problems.append(
            f"{backend}: header {field} missing, empty, or not a string")
        return
    lowered = value.lower()
    for marker in NON_EXECUTED_MARKERS:
        if marker in lowered:
            problems.append(
                f"{backend}: header {field} is placeholder/host-only "
                f"evidence ({value!r})")
            return


def compare(manifest, required, result_paths):
    """Return (ok, problems list, summary dict). Pure; unit-tested."""
    problems, cases = validate_manifest(manifest)
    manifest_sha = (manifest.get("corpus_sha256")
                    if isinstance(manifest, dict) else None)
    required = [b for b in (required or []) if isinstance(b, str) and b]
    if not required:
        problems.append("no required backends given (--require empty)")
    seen_backends = {}
    verdicts = {}  # case_id -> {backend: verdict}
    for path in result_paths:
        try:
            header, rows, line_problems = load_results(path)
        except Exception as exc:  # noqa: BLE001 - report, fail closed
            problems.append(f"{path}: unreadable result file: {exc}")
            continue
        problems.extend(line_problems)
        if header is None:
            problems.append(f"{path}: header line is not a JSON object")
            continue
        if header.get("type") != "header":
            problems.append(f"{path}: first line is not a header")
        backend = header.get("backend")
        if not is_nonempty_str(backend):
            problems.append(f"{path}: header missing backend")
            continue
        if backend in seen_backends:
            problems.append(f"duplicate backend result file: {backend}")
            continue
        seen_backends[backend] = header
        if header.get("corpus_sha256") != manifest_sha:
            problems.append(
                f"{backend}: corpus_sha256 mismatch "
                f"({header.get('corpus_sha256')!r} != {manifest_sha!r})")
        for field in ("toolchain", "execution"):
            check_evidence_field(backend, header, field, problems)
        valid_rows = []
        for idx, row in enumerate(rows, start=2):
            if row is None:
                continue  # already reported as a line problem
            cid = row.get("case_id")
            if not is_nonempty_str(cid):
                problems.append(
                    f"{backend}: line {idx} case_id not a non-empty string")
                continue
            valid_rows.append(row)
        row_ids = [r["case_id"] for r in valid_rows]
        for cid in sorted(set(row_ids)):
            if row_ids.count(cid) > 1:
                problems.append(f"{backend}: duplicate case {cid}")
        for cid in sorted(set(cases) - set(row_ids)):
            problems.append(f"{backend}: missing case {cid}")
        for r in valid_rows:
            cid = r["case_id"]
            case = cases.get(cid)
            if case is None:
                problems.append(f"{backend}: unknown case {cid}")
                continue
            bad_field = False
            for field in ("input_sha256", "status", "verdict",
                          "output_sha256"):
                if not isinstance(r.get(field), str):
                    problems.append(
                        f"{backend}: {cid} {field} missing or not a string")
                    bad_field = True
            if bad_field:
                continue
            if r["input_sha256"] != case.get("input_sha256"):
                problems.append(f"{backend}: {cid} input digest mismatch")
            status = r["status"]
            if status == "skipped":
                problems.append(f"{backend}: {cid} skipped: {r.get('reason')}")
                continue
            if status == "unsupported":
                problems.append(
                    f"{backend}: {cid} unsupported: {r.get('reason')}")
                continue
            if status != "ok":
                problems.append(f"{backend}: {cid} bad status {status!r}")
                continue
            verdict = r["verdict"]
            if verdict != case.get("expected_verdict"):
                problems.append(
                    f"{backend}: {cid} verdict {verdict!r} != "
                    f"expected {case.get('expected_verdict')!r}")
            if r["output_sha256"] != output_digest(
                    cid, verdict, case.get("input_sha256")):
                problems.append(f"{backend}: {cid} output digest mismatch")
            verdicts.setdefault(cid, {})[backend] = verdict
    for backend in required:
        if backend not in seen_backends:
            problems.append(f"absent required backend: {backend}")
    for cid, per_backend in sorted(verdicts.items()):
        if len(set(per_backend.values())) > 1:
            problems.append(f"divergent verdicts for {cid}: {per_backend}")
    summary = {
        "cases": len(cases),
        "backends": sorted(seen_backends),
        "required": required,
        "problems": len(problems),
    }
    return (not problems), problems, summary


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--require", default="",
                    help="comma-separated required backend names")
    ap.add_argument("results", nargs="+")
    args = ap.parse_args(argv)
    try:
        manifest = json.loads(pathlib.Path(args.manifest).read_text(
            encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(json.dumps({"problems": 1}, sort_keys=True))
        print(f"FAIL manifest unreadable: {exc}")
        print("PARITY FAIL")
        return 1
    required = [b.strip() for b in args.require.split(",") if b.strip()]
    ok, problems, summary = compare(manifest, required, args.results)
    print(json.dumps(summary, sort_keys=True))
    for p in problems:
        print("FAIL", p)
    print("PARITY PASS" if ok else "PARITY FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
