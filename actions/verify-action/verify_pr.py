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

import hashlib
import base64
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
SOD_POLICY_REL = ".qorhub/sod-policy.json"
SOD_BASE_REF = "origin/main"
SOD_ROLES = ("BUILDER", "WITNESS", "REVIEWER", "MERGE_AUTHORITY")
SOD_REQUIRED_ROLES = ("BUILDER", "WITNESS", "REVIEWER", "MERGE_AUTHORITY")
TAINT_TIERS = (
    "TRUSTED_OPERATOR",
    "USER_DIRECT",
    "ZKTLS_AUTHENTICATED_WEB",
    "UNTRUSTED_EXTERNAL",
    "QUARANTINED_CONFLICT",
)
QUARANTINE_TIERS = frozenset(("UNTRUSTED_EXTERNAL", "QUARANTINED_CONFLICT"))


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


def canonicalize_scid(raw):
    if not isinstance(raw, str):
        return None
    trimmed = raw.strip()
    if not trimmed or any(ch.isspace() for ch in trimmed):
        return None
    return trimmed.lower()


def measure_commit_tree_sha256(repo_root, head_sha):
    """Resolve `head_sha` as a real commit and hash that commit's tree object."""
    if not isinstance(head_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", head_sha):
        return None, None, "HEAD_SHA_INVALID"
    resolved = subprocess.run(
        ["git", "-C", repo_root, "rev-parse", "--verify", f"{head_sha}^{{commit}}"],
        capture_output=True, text=True, timeout=30,
    )
    if resolved.returncode != 0:
        return None, None, "HEAD_SHA_NOT_A_COMMIT"
    commit = resolved.stdout.strip()
    if commit != head_sha:
        return None, None, "HEAD_SHA_NOT_A_COMMIT"
    tree = subprocess.run(
        ["git", "-C", repo_root, "rev-parse", "--verify", f"{commit}^{{tree}}"],
        capture_output=True, text=True, timeout=30,
    )
    if tree.returncode != 0:
        return None, None, "TREE_OBJECT_MISSING"
    blob = subprocess.run(
        ["git", "-C", repo_root, "cat-file", "tree", tree.stdout.strip()],
        capture_output=True, timeout=30,
    )
    if blob.returncode != 0:
        return None, None, "TREE_OBJECT_MISSING"
    return commit, hashlib.sha256(blob.stdout).hexdigest(), None


def load_base_pinned_sod_policy(repo_root, ref=None):
    """Load `.qorhub/sod-policy.json` strictly from `origin/main`.

    The working-tree copy is never consulted: a PR that relaxes its own
    policy cannot override the base-pinned gate. Caller ref overrides
    are ignored.
    """
    del ref
    proc = subprocess.run(
        ["git", "-C", repo_root, "show", f"{SOD_BASE_REF}:{SOD_POLICY_REL}"],
        capture_output=True, timeout=30,
    )
    if proc.returncode != 0:
        return None, f"base-pinned {SOD_POLICY_REL} missing at {SOD_BASE_REF}"
    try:
        doc = json.loads(proc.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        return None, f"base-pinned sod policy is not JSON: {e}"
    if not isinstance(doc, dict) or doc.get("schema") != "qor.sod_policy.v1":
        return None, "base-pinned sod policy schema mismatch"
    return doc, None


def _policy_kel_roots(policy):
    roots = {}
    seats = policy.get("seats")
    if not isinstance(seats, list):
        return None, "sod policy seats missing"
    for seat in seats:
        if not isinstance(seat, dict):
            return None, "sod policy seat is not an object"
        role = seat.get("role")
        if role not in SOD_ROLES:
            continue
        found = None
        for rc in seat.get("root_controllers") or []:
            if isinstance(rc, dict) and rc.get("kind") == "KERI_KEL":
                found = rc.get("id")
                break
        canon = canonicalize_scid(found) if isinstance(found, str) else None
        if canon is None:
            return None, f"sod policy {role} missing KERI_KEL root"
        roots[role] = canon
    required = list(SOD_REQUIRED_ROLES)
    listed = policy.get("required_roles")
    if isinstance(listed, list):
        for role in listed:
            if role not in required:
                required.append(role)
    for role in required:
        if role not in roots:
            return None, f"sod policy missing {role}"
    return roots, None


def _bundle_kel_roots(bundle):
    logs = bundle.get("kel_logs")
    if not isinstance(logs, dict):
        return None, "bundle kel_logs missing"
    roots = {}
    for role in SOD_REQUIRED_ROLES:
        chain = logs.get(role)
        if not isinstance(chain, list) or not chain:
            return None, f"bundle kel_logs.{role} missing"
        ev = chain[0]
        if not isinstance(ev, dict) or ev.get("schema") != "qorhub.kel.v2":
            return None, f"bundle kel_logs.{role} is not qorhub.kel.v2"
        canon = canonicalize_scid(ev.get("scid"))
        if canon is None:
            return None, f"bundle kel_logs.{role} scid missing"
        roots[role] = canon
    return roots, None



def _is_canonical_rel_path(path):
    if not isinstance(path, str) or not path or len(path) > 4096:
        return False
    if path.startswith("/") or path.endswith("/") or "\\" in path or ":" in path:
        return False
    for ch in path:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or (0x202A <= o <= 0x202E) or (0x2066 <= o <= 0x2069):
            return False
    segs = path.split("/")
    return all(s and s not in (".", "..") for s in segs)


def _extract_merge_authority_scid(bundle):
    kel_logs = bundle.get("kel_logs")
    if not isinstance(kel_logs, dict):
        return None
    chain = kel_logs.get("MERGE_AUTHORITY")
    if not isinstance(chain, list) or not chain:
        return None
    latest = chain[-1]
    if not isinstance(latest, dict):
        return None
    scid = latest.get("scid")
    return scid if isinstance(scid, str) and scid else None


def _has_structural_declassification(
    declassifications,
    path,
    blob_sha256,
    products_root=None,
    expected_approver_did=None,
    expected_from_tier="UNTRUSTED_EXTERNAL",
):
    """Structural check for a MERGE_AUTHORITY qor.declassification.v1 envelope.

    Cryptographic PQ signature checks over the PAE bytes against the
    bundle's MERGE_AUTHORITY KEL key are enforced by qor_verify_bundle.
    """
    if not isinstance(declassifications, list) or not expected_approver_did:
        return False
    for raw_b64 in declassifications:
        if not isinstance(raw_b64, str) or not raw_b64:
            continue
        try:
            pad = "=" * ((4 - len(raw_b64) % 4) % 4)
            env = json.loads(base64.urlsafe_b64decode(raw_b64 + pad).decode("utf-8"))
            if not isinstance(env, dict):
                continue
            if env.get("payloadType") != "application/vnd.qorhub.declassification.v1+json":
                continue
            sigs = env.get("signatures")
            if not isinstance(sigs, list) or not sigs:
                continue
            p_b64 = env.get("payload")
            if not isinstance(p_b64, str) or not p_b64:
                continue
            ppad = "=" * ((4 - len(p_b64) % 4) % 4)
            doc = json.loads(base64.urlsafe_b64decode(p_b64 + ppad).decode("utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict):
            continue
        if doc.get("schema") != "qor.declassification.v1":
            continue
        if doc.get("role") != "MERGE_AUTHORITY":
            continue
        approver = doc.get("approver_did")
        if not isinstance(approver, str) or not approver or approver != expected_approver_did:
            continue
        if doc.get("path") != path or doc.get("blob_sha256") != blob_sha256:
            continue
        pr = doc.get("products_root")
        if not isinstance(pr, str) or not SHA_RE.match(pr):
            continue
        if products_root is not None and pr != products_root:
            continue
        if doc.get("from_tier") not in TAINT_TIERS or doc.get("to_tier") not in TAINT_TIERS:
            continue
        if doc.get("from_tier") != expected_from_tier:
            continue
        if doc.get("to_tier") in QUARANTINE_TIERS:
            continue
        return True
    return False


def taint_binding_gate(bundle):
    """Wave W4 dual-plane taint-to-sandbox gate for qor.bundle.v2.

    Any Git-modified file lacking a matching witnessed taint record, or
    carrying QUARANTINE_TIER / UNTRUSTED_EXTERNAL without a MERGE_AUTHORITY
    declassification event, fails closed with TAINTED_AUTONOMOUS_ACTION.

    Wave W4/W5 boundary: checks structural self-consistency and delegates
    cryptographic declassification and KEL signature checks to qor_verify_bundle.
    Bundle-level signing of taint_binding and live git diff-tree cross-checking
    against the commit graph are tracked for Wave W5.
    """
    if "taint_binding" not in bundle:
        return None, "TAINT_BINDING_ABSENT"
    tb = bundle["taint_binding"]
    if not isinstance(tb, dict):
        return "TAINTED_AUTONOMOUS_ACTION", "TAINT_BINDING_INVALID"
    modified = tb.get("modified_files")
    witnessed = tb.get("witnessed_taints")
    if not isinstance(modified, list) or not isinstance(witnessed, list):
        return "TAINTED_AUTONOMOUS_ACTION", "TAINT_BINDING_INVALID"
    wt_by_path = {}
    for entry in witnessed:
        if not isinstance(entry, dict):
            return "TAINTED_AUTONOMOUS_ACTION", "TAINT_BINDING_INVALID"
        path = entry.get("path")
        blob = entry.get("blob_sha256")
        tier = entry.get("taint_tier")
        pr = entry.get("products_root")
        if (
            not _is_canonical_rel_path(path)
            or not isinstance(blob, str) or not SHA_RE.match(blob)
            or tier not in TAINT_TIERS
            or not isinstance(pr, str) or not SHA_RE.match(pr)
        ):
            return "TAINTED_AUTONOMOUS_ACTION", "TAINT_BINDING_INVALID"
        if path in wt_by_path:
            return "TAINTED_AUTONOMOUS_ACTION", "TAINT_BINDING_DUPLICATE_PATH"
        wt_by_path[path] = (blob, tier, pr)
    if "declassifications" in tb:
        declassifications = tb["declassifications"]
        if not isinstance(declassifications, list) or not all(isinstance(d, str) for d in declassifications):
            return "TAINTED_AUTONOMOUS_ACTION", "TAINT_BINDING_INVALID"
    else:
        declassifications = []
    ma_scid = _extract_merge_authority_scid(bundle)
    for mf in modified:
        if not isinstance(mf, dict):
            return "TAINTED_AUTONOMOUS_ACTION", "TAINT_BINDING_INVALID"
        path = mf.get("path")
        blob = mf.get("blob_sha256")
        if not _is_canonical_rel_path(path) or not isinstance(blob, str) or not SHA_RE.match(blob):
            return "TAINTED_AUTONOMOUS_ACTION", "TAINT_BINDING_INVALID"
        wt = wt_by_path.get(path)
        if wt is None or wt[0] != blob:
            if not _has_structural_declassification(
                declassifications,
                path,
                blob,
                None,
                expected_approver_did=ma_scid,
                expected_from_tier="UNTRUSTED_EXTERNAL",
            ):
                return "TAINTED_AUTONOMOUS_ACTION", "UNWITNESSED_FILE_QUARANTINED"
        else:
            _, tier, pr = wt
            if tier in QUARANTINE_TIERS:
                if not _has_structural_declassification(
                    declassifications,
                    path,
                    blob,
                    pr,
                    expected_approver_did=ma_scid,
                    expected_from_tier=tier,
                ):
                    return "TAINTED_AUTONOMOUS_ACTION", "TAINTED_WRITE_REQUIRES_MERGE_AUTHORITY"
    return None, "TAINT_BINDING_OK"


def sod_gate(bundle, policy, expected_head, expected_tree):
    """Pairwise-disjoint KEL roots + dual pin. Fail closed.

    Returns `(verdict, detail)` where verdict is `None` on success.
    """
    policy_roots, err = _policy_kel_roots(policy)
    if err:
        return "FAIL_SOD_VIOLATION", err
    ids = list(policy_roots.values())
    if len(ids) != len(set(ids)):
        return "FAIL_SOD_VIOLATION", "policy KEL roots are not pairwise disjoint"
    bundle_roots, err = _bundle_kel_roots(bundle)
    if err:
        return "FAIL_SOD_VIOLATION", err
    bids = list(bundle_roots.values())
    if len(bids) != len(set(bids)):
        return "FAIL_SOD_VIOLATION", "KEL_ROOT_COLLISION"
    for role, scid in bundle_roots.items():
        pinned = policy_roots.get(role)
        if pinned is None or pinned != scid:
            return "FAIL_SOD_VIOLATION", "KEL_ROOT_UNREGISTERED"
    head = bundle.get("head_sha")
    tree = bundle.get("tree_sha256")
    if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head):
        return "FAIL_SOD_VIOLATION", "HEAD_SHA_INVALID"
    if not isinstance(tree, str) or not SHA_RE.match(tree):
        return "FAIL_SOD_VIOLATION", "TREE_SHA256_INVALID"
    if not expected_head or not expected_tree:
        return "FAIL_SOD_VIOLATION", "DUAL_PIN_REQUIRED"
    if expected_head != head:
        return "FAIL_SOD_VIOLATION", "HEAD_SHA_MISMATCH"
    if expected_tree != tree:
        return "FAIL_SOD_VIOLATION", "TREE_SHA256_MISMATCH"
    taint_verdict, taint_detail = taint_binding_gate(bundle)
    if taint_verdict is not None:
        return taint_verdict, taint_detail
    return None, "SOD_OK"


def peek_bundle_schema(path):
    try:
        with open(path, "rb") as fh:
            doc = json.loads(fh.read().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, None
    if isinstance(doc, dict):
        return doc.get("schema"), doc
    return None, None


def main_bundle_v2(bundle_path, bundle_doc):
    repo = os.environ.get("QOR_REPO_ROOT", "").strip() or os.getcwd()
    cli = os.environ.get("QOR_BUNDLE_CLI", "").strip()
    expected_head = os.environ.get("QOR_HEAD_SHA", "").strip()
    expected_tree = os.environ.get("QOR_TREE_SHA256", "").strip()
    key_pin = os.environ.get("QOR_KEY_PIN", "").strip()
    if not cli or not os.path.isfile(cli):
        fail("QOR_BUNDLE_CLI required for qor.bundle.v2", 2)
    if not expected_head or not expected_tree:
        write_outputs("FAIL_SOD_VIOLATION", "")
        write_summary("FAIL_SOD_VIOLATION", "FAILED", "DUAL_PIN_REQUIRED")
        fail("FAIL_SOD_VIOLATION: DUAL_PIN_REQUIRED")
    measured_head, measured_tree, measure_err = measure_commit_tree_sha256(repo, expected_head)
    if measure_err:
        write_outputs("FAIL_SOD_VIOLATION", "")
        write_summary("FAIL_SOD_VIOLATION", "FAILED", measure_err)
        fail(f"FAIL_SOD_VIOLATION: {measure_err}")
    if measured_tree != expected_tree:
        write_outputs("FAIL_SOD_VIOLATION", "")
        write_summary("FAIL_SOD_VIOLATION", "FAILED", "TREE_SHA256_MISMATCH")
        fail("FAIL_SOD_VIOLATION: TREE_SHA256_MISMATCH")
    policy, err = load_base_pinned_sod_policy(repo)
    if policy is None:
        write_outputs("FAIL_SOD_VIOLATION", "")
        write_summary("FAIL_SOD_VIOLATION", "FAILED", err)
        fail(err)
    verdict, detail = sod_gate(bundle_doc, policy, measured_head, measured_tree)
    if verdict is not None:
        write_outputs(verdict, "")
        write_summary(verdict, "FAILED", detail)
        fail(f"{verdict}: {detail}")
    policy_path = os.path.join(
        tempfile.mkdtemp(prefix="qor_sod_"), "sod-policy.json")
    with open(policy_path, "w", encoding="utf-8") as fh:
        json.dump(policy, fh, separators=(",", ":"), sort_keys=True)
    cmd = [cli, "--bundle", bundle_path, "--policy", policy_path,
           "--head-sha", measured_head, "--tree-sha256", measured_tree]
    if key_pin:
        cmd.extend(["--key-pin", key_pin])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        fail(f"cli invocation failed: {e}", 2)
    sys.stderr.write(proc.stderr)
    try:
        out = json.loads(proc.stdout)
    except json.JSONDecodeError:
        fail("qor_verify_bundle did not emit JSON")
    kernel_verdict = str(out.get("verdict", "FAIL_SOD_VIOLATION"))
    honest = str(out.get("honest_limits") or detail)
    write_outputs(kernel_verdict, "")
    write_summary(kernel_verdict, "PASSED" if out.get("ok") is True else "FAILED", honest)
    if proc.returncode != 0 or out.get("ok") is not True:
        fail(f"qor_verify_bundle verdict {kernel_verdict}")
    print(f"verify_pr: PASS - {kernel_verdict}")
    sys.exit(0)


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
    if bundle and os.path.isfile(bundle):
        schema, bundle_doc = peek_bundle_schema(bundle)
        if schema == "qor.bundle.v2" and isinstance(bundle_doc, dict):
            main_bundle_v2(bundle, bundle_doc)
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
