#!/usr/bin/env python3
"""QorHub PR-gate wrapper (spec S8.1): invoke the offline `qor_verify_cli`
binary on a submission bundle (`{anchor, session_envelope,
rail_b_receipt}`) against a pinned `qor.anchor_policy.v2` and a pinned
`qor.gate_trust.v1`, validate the emitted SLSA Verification Summary
(in-toto Statement v1), and surface the graded `qor.verdict.v2` to the
GitHub Action.

Python standard library only; zero network calls; fail closed — any
subprocess failure, missing artifact, malformed VSA, or non-passing
verificationResult exits non-zero.

Inputs arrive as environment variables (wired by action.yml):
    QOR_BUNDLE      - path to the submission bundle JSON
    QOR_POLICY      - path to the qor.anchor_policy.v2 JSON
    QOR_TRUST       - path to the qor.gate_trust.v1 pinned-trust JSON
    QOR_VSA_OUTPUT  - destination path for the validated VSA JSON
    QOR_CLI_BINARY  - path to the compiled qor_verify_cli binary
Outputs (to $GITHUB_OUTPUT, else stdout):
    verdict, vsa-path
Step summary (to $GITHUB_STEP_SUMMARY, else stdout): Markdown verdict
line plus the mandatory Honest Limits text.

Freshness: a pre-existing VSA at QOR_VSA_OUTPUT is unlinked at the
VERY START of execution — before any input validation — so a missing
input or early exit can never leave a stale passing VSA on disk. The
CLI then writes to a fresh per-run temp path that is promoted only
after structural + verdict/result consistency checks.

Consistency: verificationResult "PASSED" is valid ONLY with verdict
"VERIFIED_ANCHORED_PQ", and wrapper success additionally requires CLI
exit 0. Any mismatched pair is rejected fail closed.
"""

import json
import os
import re
import subprocess
import sys
import tempfile

REQUIRED_VSA = (
    "_type",
    "subject",
    "predicateType",
    "predicate",
)
REQUIRED_PREDICATE = (
    "verifier",
    "timeVerified",
    "verificationResult",
    "policy",
    "verdict",
    "honestLimits",
)
VERDICT_RE = re.compile(r"^(VERIFIED_ANCHORED_PQ|VERIFIED_LOCAL_HARDWARE_ONLY|"
                        r"CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED|TAINTED_AUTONOMOUS_ACTION|"
                        r"MANDATE_VIOLATION_ABORTED|PARTIAL|ABSTAIN_UNCERTAIN|FAIL_[A-Z_]+)$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
PASSING_VERDICT = "VERIFIED_ANCHORED_PQ"


def fail(msg, code=1):
    print(f"verify_pr: FAIL CLOSED — {msg}", file=sys.stderr)
    sys.exit(code)


def parse_vsa(path):
    """Return (doc, None) or (None, reason). Never exits — callers decide."""
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        return None, f"VSA not well-formed JSON: {e}"
    def err(msg):
        return None, msg
    if not isinstance(doc, dict):
        return err("VSA root is not an object")
    for k in REQUIRED_VSA:
        if k not in doc:
            return err(f"VSA missing member {k}")
    if doc["_type"] != "https://in-toto.io/Statement/v1":
        return err("VSA _type is not in-toto Statement v1")
    if doc["predicateType"] != "https://slsa.dev/verification_summary/v1":
        return err("VSA predicateType is not slsa verification_summary/v1")
    if not isinstance(doc["subject"], list) or not doc["subject"]:
        return err("VSA subject is empty")
    subject = doc["subject"][0]
    if not isinstance(subject.get("name"), str) or not subject["name"]:
        return err("VSA subject name missing")
    if not SHA_RE.match(str(subject.get("digest", {}).get("sha256", ""))):
        return err("VSA subject digest is not a sha256 hex")
    pred = doc["predicate"]
    if not isinstance(pred, dict):
        return err("VSA predicate is not an object")
    for k in REQUIRED_PREDICATE:
        if k not in pred:
            return err(f"VSA predicate missing {k}")
    verifier = pred["verifier"]
    if not isinstance(verifier, dict) \
            or not isinstance(verifier.get("id"), str) \
            or not verifier["id"].strip():
        return err("VSA verifier.id missing or empty")
    policy = pred["policy"]
    if not isinstance(policy, dict) \
            or not isinstance(policy.get("uri"), str) \
            or not policy["uri"].strip():
        return err("VSA policy.uri missing or empty")
    if not SHA_RE.match(str(policy.get("digest", {}).get("sha256", ""))):
        return err("VSA policy.digest.sha256 not a sha256 hex")
    if not TIME_RE.match(str(pred["timeVerified"])):
        return err("VSA timeVerified not RFC3339 Zulu")
    if pred["verificationResult"] not in ("PASSED", "FAILED"):
        return err("VSA verificationResult not PASSED/FAILED")
    if not VERDICT_RE.match(str(pred["verdict"])):
        return err("VSA verdict is not a qor.verdict.v2 code")
    if not isinstance(pred["honestLimits"], str) or not pred["honestLimits"].strip():
        return err("VSA honestLimits missing or empty")
    # Strict verdict/result consistency: PASSED is only ever emitted
    # alongside the top grade, and the top grade is only ever PASSED.
    if (pred["verificationResult"] == "PASSED") != (pred["verdict"] == PASSING_VERDICT):
        return err("VSA verificationResult/verdict pair is inconsistent")
    return doc, None


def write_outputs(verdict, vsa_path):
    out_path = os.environ.get("GITHUB_OUTPUT")
    lines = [f"verdict={verdict}", f"vsa-path={vsa_path}"]
    if out_path:
        with open(out_path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))


def write_summary(verdict, result, honest_limits):
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    text = (
        "### QorHub verify-action\n\n"
        f"- **Verdict:** `{verdict}`\n"
        f"- **Verification result:** `{result}`\n\n"
        f"**Honest limits:** {honest_limits}\n"
    )
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text)


def main():
    bundle = os.environ.get("QOR_BUNDLE", "").strip()
    policy = os.environ.get("QOR_POLICY", "").strip()
    trust = os.environ.get("QOR_TRUST", "").strip()
    vsa_out = os.environ.get("QOR_VSA_OUTPUT", "").strip()
    cli = os.environ.get("QOR_CLI_BINARY", "").strip()
    # Freshness FIRST: remove any pre-existing VSA at the requested
    # output before ANY input validation can bail out — a missing input
    # or early exit must never leave a stale PASSED VSA on disk.
    if vsa_out:
        try:
            os.unlink(vsa_out)
        except FileNotFoundError:
            pass
        except OSError as e:
            fail(f"cannot clear stale VSA {vsa_out}: {e}")
    if not all([bundle, policy, trust, vsa_out, cli]):
        fail("QOR_BUNDLE / QOR_POLICY / QOR_TRUST / "
             "QOR_VSA_OUTPUT / QOR_CLI_BINARY all required", 2)
    for name, path in (("cli", cli), ("bundle", bundle),
                       ("policy", policy), ("trust", trust)):
        if not os.path.isfile(path):
            fail(f"{name} not found: {path}", 2)

    # The CLI writes to a fresh per-run temp sibling that is promoted
    # only after validation — nothing pre-existing is ever published.
    tmp_vsa = os.path.join(
        os.path.dirname(os.path.abspath(vsa_out)) or ".",
        f".vsa-{os.getpid()}-{next(tempfile._get_candidate_names())}.json")
    try:
        os.unlink(tmp_vsa)
    except FileNotFoundError:
        pass
    except OSError as e:
        fail(f"cannot clear stale VSA {tmp_vsa}: {e}")

    cmd = [cli, "--bundle", bundle, "--policy", policy,
           "--trust", trust, "--out-vsa", tmp_vsa]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        fail(f"cli invocation failed: {e}", 2)
    sys.stderr.write(proc.stderr)

    # Consume ONLY a VSA produced by this run.
    vsa = None
    vsa_err = "VSA not emitted"
    if os.path.isfile(tmp_vsa):
        vsa, vsa_err = parse_vsa(tmp_vsa)
        if vsa is None:
            try:
                os.unlink(tmp_vsa)
            except OSError:
                pass
    if vsa is None:
        verdict = "FAIL_VSA_MISSING" if vsa_err == "VSA not emitted" \
            else "FAIL_VSA_INVALID"
        result = "FAILED"
        honest = ("Verification could not produce valid evidence - treat "
                  "the artifact as unverified.")
        published = ""
    else:
        pred = vsa["predicate"]
        verdict = pred["verdict"]
        result = pred["verificationResult"]
        honest = pred["honestLimits"]
        # CLI exit status must agree with the consistent PASSED pair.
        if (proc.returncode == 0) != \
                (result == "PASSED" and verdict == PASSING_VERDICT):
            try:
                os.unlink(tmp_vsa)
            except OSError:
                pass
            fail(f"cli exit {proc.returncode} inconsistent with "
                 f"{result} / {verdict}")
        os.replace(tmp_vsa, vsa_out)
        published = vsa_out

    write_outputs(verdict, published)
    write_summary(verdict, result, honest)

    if proc.returncode != 0:
        fail(f"qor_verify_cli exited {proc.returncode} (verdict {verdict})")
    if not (result == "PASSED" and verdict == PASSING_VERDICT):
        fail(f"verificationResult {result} / {verdict}")
    print(f"verify_pr: PASS - {verdict}")
    sys.exit(0)


if __name__ == "__main__":
    main()
