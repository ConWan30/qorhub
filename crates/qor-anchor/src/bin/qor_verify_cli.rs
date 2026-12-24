//! `qor_verify_cli` — offline PR-gate verifier (spec §8.1).
//!
//! Verifies submission evidence against pinned trust inputs through the
//! **cryptographic** kernel path only, grades the result as a
//! `qor.verdict.v2` code, and emits a canonical SLSA Summary (in-toto
//! Statement v1).
//!
//! Inputs:
//!   `--bundle <path>`   JSON object `{anchor, session_envelope, rail_b_receipt}`:
//!                       `anchor` is a `qor.anchor.v2` doc; `session_envelope` is a
//!                       `qor.dsse.v2` envelope (`payloadType`
//!                       `application/vnd.qorhub.session.v2+json`) whose payload's
//!                       `seal_root` must equal the anchor's `session_root_sha256`;
//!                       `rail_b_receipt` carries real IIP-66 delegate signatures.
//!   `--anchor <path>`   bare `qor.anchor.v2` doc — no session-chain evidence, so
//!                       the verdict can never exceed `ABSTAIN_UNCERTAIN`.
//!   `--policy <path>`   `qor.anchor_policy.v2` (single byte snapshot, hashed + parsed).
//!   `--trust <path>`    `qor.gate_trust.v1` pinned session signers + Rail B delegate
//!                       set (required with `--bundle` — never embedded in evidence).
//!   `--out-vsa <path>`  output path for the emitted VSA.
//!
//! Exit codes: `0` ONLY on `VERIFIED_ANCHORED_PQ`; `1` = verification
//! produced a `FAILED` result; `2` = usage/parse/policy failure.
//! Everything fails closed.
//!
//! `--emit-fixture <dir>` (sole argument; compiled only with the
//! non-default `fixture` feature) writes a real `0x06` ML-DSA-44
//! C2SP checkpoint + `0x0201` hybrid-PQ composite session envelope
//! (`bundle.json`), a classical Ed25519-only session bundle
//! (`bundle_ed25519.json` — exercises the PQ-downgrade gate), and
//! `anchor.json` + `policy.json` + `trust.json` so the action's tests
//! exercise real signatures rather than opaque bytes.

use qor_anchor::rail_b_iotex::{
    DelegateKey, DelegateSig, EpochFinalityProof, IotexRailBReceipt, QorAnchorBundle, RailBPolicy,
};
use qor_anchor::policy::load_policy_json;
use qor_verify_core::anchor_v2::{
    anchor_outcome, b64_decode_strict, parse_anchor_doc, AnchorPolicy, AnchorQuorum,
    AnchorReceipt, SIG_TYPE_MLDSA44,
};
use qor_verify_core::dsse_v2::{b64url_decode, pae_write, parse_envelope};
use qor_verify_core::jcs::decode_hex;
use qor_verify_core::pq::{self, key_thumbprint};
use qor_verify_core::session_v2::{KeyCache, SESSION_PAYLOAD_TYPE};
use qor_verify_core::verdict_v2::{grade_chain_anchored, AnchorOutcome, VerdictCode};
use qor_verify_core::{canonicalize, parse_strict, sha256_hex, AlgorithmId, Value};
use std::process::ExitCode;

const HONEST_LIMITS_PQ: &str = "Session envelope signature, anchor checkpoint quorum, and \
     subject binding checked locally against pinned trust inputs. This does not contact any \
     external anchor service and does not establish when the evidence was recorded.";
const HONEST_LIMITS_GENERIC: &str = "Cryptographic checks ran offline against pinned trust \
     inputs. No external anchor or timestamp was consulted - this does not establish when the \
     session was recorded or the identity of the key holder.";

fn usage() -> ! {
    eprintln!(
        "usage: qor_verify_cli (--bundle <path>|--anchor <path>) --policy <path> \
         [--trust <path>] --out-vsa <path> [--emit-fixture <dir>]"
    );
    std::process::exit(2)
}

fn rfc3339_now() -> String {
    // Civil-from-days conversion (Howard Hinnant) — dependency-free.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn hex32(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Emit the canonical SLSA VSA for `(verdict, subject)`.
fn emit_vsa(
    out_path: &str,
    subject_name: &str,
    subject_sha256: &str,
    policy_uri: &str,
    policy_sha256: &str,
    verdict: VerdictCode,
    passed: bool,
) -> Result<(), String> {
    let verification_result = if passed { "PASSED" } else { "FAILED" };
    let honest_limits = if verdict == VerdictCode::VerifiedAnchoredPq {
        HONEST_LIMITS_PQ
    } else {
        HONEST_LIMITS_GENERIC
    };
    let doc = Value::Object(vec![
        ("_type".to_string(), Value::String("https://in-toto.io/Statement/v1".into())),
        (
            "subject".to_string(),
            Value::Array(vec![Value::Object(vec![
                ("name".to_string(), Value::String(subject_name.into())),
                (
                    "digest".to_string(),
                    Value::Object(vec![(
                        "sha256".to_string(),
                        Value::String(subject_sha256.into()),
                    )]),
                ),
            ])]),
        ),
        (
            "predicateType".to_string(),
            Value::String("https://slsa.dev/verification_summary/v1".into()),
        ),
        (
            "predicate".to_string(),
            Value::Object(vec![
                (
                    "verifier".to_string(),
                    Value::Object(vec![(
                        "id".to_string(),
                        Value::String(
                            "https://github.com/ConWan30/qorhub/actions/verify-action/v1".into(),
                        ),
                    )]),
                ),
                ("timeVerified".to_string(), Value::String(rfc3339_now())),
                (
                    "verificationResult".to_string(),
                    Value::String(verification_result.into()),
                ),
                (
                    "policy".to_string(),
                    Value::Object(vec![
                        ("uri".to_string(), Value::String(policy_uri.into())),
                        (
                            "digest".to_string(),
                            Value::Object(vec![(
                                "sha256".to_string(),
                                Value::String(policy_sha256.into()),
                            )]),
                        ),
                    ]),
                ),
                ("verdict".to_string(), Value::String(verdict.name().into())),
                ("honestLimits".to_string(), Value::String(honest_limits.into())),
                ("verifiedLevels".to_string(), Value::Array(vec![])),
            ]),
        ),
    ]);
    let canon = canonicalize(&doc);
    std::fs::write(out_path, canon).map_err(|e| format!("write {out_path}: {e}"))
}

/// A pinned session-envelope signer from `qor.gate_trust.v1`.
struct SessionSigner {
    keyid: [u8; 32],
    alg: AlgorithmId,
    public_key: Vec<u8>,
}

/// Parsed `qor.gate_trust.v1` trust file (pinned session signers plus
/// the pinned Rail B delegate set / quorum — never carried inside
/// evidence).
struct TrustFile {
    session_signers: Vec<SessionSigner>,
    rail_b: Option<RailBPolicy>,
}

fn req_member_set(v: &Value, allowed: &[&str]) -> Result<(), String> {
    let Value::Object(rows) = v else { return Err("expected object".into()) };
    for (k, _) in rows {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("unexpected member {k}"));
        }
    }
    Ok(())
}

fn get<'a>(v: &'a Value, k: &str) -> Result<&'a Value, String> {
    v.get(k).ok_or_else(|| format!("missing member {k}"))
}

fn req_str<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    get(v, k)?.as_str().ok_or_else(|| format!("member {k} not a string"))
}

fn req_u64_str(v: &Value, k: &str) -> Result<u64, String> {
    let s = req_str(v, k)?;
    if s.is_empty()
        || (s.len() > 1 && s.starts_with('0'))
        || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("member {k} not canonical base-10"));
    }
    s.parse::<u64>().map_err(|_| format!("member {k} overflows u64"))
}

fn req_hex(v: &Value, k: &str, n: usize) -> Result<Vec<u8>, String> {
    let s = req_str(v, k)?;
    decode_hex(s, n).ok_or_else(|| format!("member {k} not {n}-byte hex"))
}

fn req_alg(v: &Value, k: &str) -> Result<AlgorithmId, String> {
    AlgorithmId::from_name(req_str(v, k)?).ok_or_else(|| format!("member {k} unknown alg"))
}

/// Load + strictly validate `qor.gate_trust.v1`.
fn load_trust(bytes: &[u8]) -> Result<TrustFile, String> {
    let root = parse_strict(bytes).map_err(|e| format!("trust parse: {e:?}"))?;
    req_member_set(
        &root,
        &["schema", "session_signers", "rail_b_chain_ids", "rail_b_quorum", "rail_b_delegates"],
    )?;
    if req_str(&root, "schema")? != "qor.gate_trust.v1" {
        return Err("trust schema is not qor.gate_trust.v1".into());
    }
    let mut session_signers = Vec::new();
    if let Some(Value::Array(rows)) = root.get("session_signers") {
        for s in rows {
            req_member_set(s, &["keyid", "alg", "public_key_b64"])?;
            let keyid = KeyCache::parse_keyid(req_str(s, "keyid")?)
                .map_err(|e| format!("session_signers.keyid: {e:?}"))?;
            let alg = req_alg(s, "alg")?;
            let public_key = b64_decode_strict(req_str(s, "public_key_b64")?)
                .map_err(|e| format!("session_signers.public_key_b64: {e:?}"))?;
            // Pin binds pk -> keyid cryptographically at verify time.
            if key_thumbprint(alg, &public_key).map_err(|e| format!("thumbprint: {e:?}"))?
                != keyid
            {
                return Err("session_signers keyid does not match public key".into());
            }
            session_signers.push(SessionSigner { keyid, alg, public_key });
        }
    }
    let rail_b = match root.get("rail_b_quorum") {
        None => None,
        Some(_) => {
            let quorum = req_u64_str(&root, "rail_b_quorum")? as usize;
            let Value::Array(cid_vals) = get(&root, "rail_b_chain_ids")? else {
                return Err("rail_b_chain_ids not an array".into());
            };
            let mut chain_ids = Vec::new();
            for c in cid_vals {
                chain_ids
                    .push(u64::try_from(c.as_int().ok_or("chain_id not int")?)
                        .map_err(|_| "chain_id negative".to_string())?);
            }
            let Value::Array(rows) = get(&root, "rail_b_delegates")? else {
                return Err("rail_b_delegates not an array".into());
            };
            let mut delegates = Vec::new();
            for d in rows {
                req_member_set(d, &["key_id_hex", "alg", "public_key_b64"])?;
                let key_id: [u8; 32] = req_hex(d, "key_id_hex", 32)?
                    .try_into()
                    .map_err(|_| "key_id_hex".to_string())?;
                let alg = req_alg(d, "alg")?;
                let public_key = b64_decode_strict(req_str(d, "public_key_b64")?)
                    .map_err(|e| format!("delegate public_key_b64: {e:?}"))?;
                delegates.push(DelegateKey { key_id, alg, public_key });
            }
            Some(RailBPolicy { chain_ids, delegates, quorum })
        }
    };
    Ok(TrustFile { session_signers, rail_b })
}

/// Outcome of the session-chain leg of a bundle.
enum ChainState {
    /// No `session_envelope` member presented.
    Absent,
    /// Envelope presented but failed signature/pinning/binding checks.
    Invalid,
    /// Envelope verified against pinned signers and bound to the anchor
    /// root; `pq` records whether at least one verified signature used a
    /// post-quantum or hybrid-PQ suite (any alg other than
    /// `ed25519-strict`). `VERIFIED_ANCHORED_PQ` requires `pq == true`.
    Verified { pq: bool },
}

/// Verify the `qor.dsse.v2` session envelope: canonical form, session
/// payload type, `seal_root` == `session_root_sha256`, and EVERY
/// presented signature verified via `pq::verify` against a pinned
/// `qor.gate_trust.v1` session signer (unpinned keyids are not skipped —
/// they fail the envelope). Returns `Some(pq)` where `pq` is true when
/// at least one verified signature used a PQ/hybrid-PQ suite.
fn verify_session_envelope(env_val: &Value, root: &[u8; 32], trust: &TrustFile) -> Option<bool> {
    let raw = canonicalize(env_val);
    let env = parse_envelope(&raw).ok()?;
    if env.payload_type.as_bytes() != SESSION_PAYLOAD_TYPE {
        return None;
    }
    let plen = qor_verify_core::dsse_v2::b64url_decoded_len(env.payload_b64.as_bytes()).ok()?;
    let mut payload = vec![0u8; plen];
    if b64url_decode(env.payload_b64.as_bytes(), &mut payload).is_err() {
        return None;
    }
    let pv = parse_strict(&payload).ok()?;
    if req_member_set(
        &pv,
        &["schema", "session_id", "hop", "first_hop", "closed", "seal_root", "prev_seal_root"],
    )
    .is_err()
    {
        return None;
    }
    if req_str(&pv, "schema").ok()? != "qor.session.v2" {
        return None;
    }
    let seal_root = req_hex(&pv, "seal_root", 32).ok()?;
    if seal_root.as_slice() != root {
        return None;
    }
    let mut pae_buf = vec![0u8; qor_verify_core::dsse_v2::pae_len(
        SESSION_PAYLOAD_TYPE,
        &payload,
    )];
    let n = pae_write(SESSION_PAYLOAD_TYPE, &payload, &mut pae_buf).ok()?;
    let pae = &pae_buf[..n];

    let mut count = 0usize;
    let mut saw_pq = false;
    for sig in env.signature_iter() {
        let sref = sig.ok()?;
        let alg = AlgorithmId::from_name(sref.alg)?;
        let keyid = KeyCache::parse_keyid(sref.keyid).ok()?;
        let slen = qor_verify_core::dsse_v2::b64url_decoded_len(sref.sig_b64.as_bytes()).ok()?;
        let mut sig = vec![0u8; slen];
        if b64url_decode(sref.sig_b64.as_bytes(), &mut sig).is_err() {
            return None;
        }
        let signer = trust
            .session_signers
            .iter()
            .find(|s| s.keyid == keyid && s.alg == alg)?; // unpinned keyid — fail closed
        if pq::verify(alg, &signer.public_key, pae, b"", &sig).is_err() {
            return None;
        }
        saw_pq |= alg != AlgorithmId::Ed25519Strict;
        count += 1;
    }
    (count >= 1).then_some(saw_pq)
}

/// Build an `EpochFinalityProof` from a `rail_b_receipt` bundle member.
fn build_rail_b_proof(v: &Value) -> Result<EpochFinalityProof, String> {
    req_member_set(
        v,
        &[
            "chain_id",
            "epoch",
            "block_height",
            "session_root_sha256",
            "finality_checkpoint_sha256",
            "mba_address",
            "pq_scheme",
            "signatures",
        ],
    )?;
    let chain_id = u64::try_from(
        get(v, "chain_id")?.as_int().ok_or("chain_id not int")?,
    )
    .map_err(|_| "chain_id negative".to_string())?;
    let mba_addr = req_str(v, "mba_address")?;
    let mba_hex = mba_addr
        .strip_prefix("0x")
        .filter(|_| mba_addr.len() == 42)
        .ok_or("mba_address must be 0x<40 hex>")?;
    let mba_address: [u8; 20] = decode_hex(mba_hex, 20)
        .ok_or("mba_address not hex")?
        .try_into()
        .map_err(|_| "mba_address".to_string())?;
    let Value::Array(sig_rows) = get(v, "signatures")? else {
        return Err("signatures not an array".into());
    };
    let mut signatures = Vec::new();
    for s in sig_rows {
        req_member_set(s, &["key_id_hex", "signature_b64"])?;
        signatures.push(DelegateSig {
            key_id: req_hex(s, "key_id_hex", 32)?
                .try_into()
                .map_err(|_| "key_id_hex".to_string())?,
            signature: b64_decode_strict(req_str(s, "signature_b64")?)
                .map_err(|e| format!("signature_b64: {e:?}"))?,
        });
    }
    Ok(EpochFinalityProof {
        chain_id,
        epoch: req_u64_str(v, "epoch")?,
        block_height: req_u64_str(v, "block_height")?,
        session_root_sha256: req_hex(v, "session_root_sha256", 32)?
            .try_into()
            .map_err(|_| "session_root_sha256".to_string())?,
        finality_checkpoint_sha256: req_hex(v, "finality_checkpoint_sha256", 32)?
            .try_into()
            .map_err(|_| "finality_checkpoint_sha256".to_string())?,
        mba_address,
        pq_scheme: req_alg(v, "pq_scheme")?,
        signatures,
    })
}

/// When the doc carries a structural `rail_b` member, every signed field
/// in the receipt must match it exactly (no silent divergence between
/// the metadata and the cryptographic proof).
fn rail_b_fields_match(member: &Value, p: &EpochFinalityProof) -> bool {
    let same_u64 = |k: &str, want: u64| -> bool {
        req_u64_str(member, k).map(|v| v == want).unwrap_or(false)
    };
    let same_hex = |k: &str, want: &[u8]| -> bool {
        req_hex(member, k, want.len()).map(|v| v == want).unwrap_or(false)
    };
    let chain_ok = member
        .get("chain_id")
        .and_then(|v| v.as_int())
        .and_then(|i| u64::try_from(i).ok())
        == Some(p.chain_id);
    let mba_ok = req_str(member, "mba_address")
        .map(|a| a == format!("0x{}", hex32(&p.mba_address)).as_str())
        .unwrap_or(false);
    let scheme_ok = req_str(member, "pq_scheme")
        .map(|s| s == p.pq_scheme.name())
        .unwrap_or(true); // optional member
    chain_ok
        && same_u64("epoch", p.epoch)
        && same_u64("block_height", p.block_height)
        && same_hex("session_root_sha256", &p.session_root_sha256)
        && same_hex("finality_checkpoint_sha256", &p.finality_checkpoint_sha256)
        && mba_ok
        && scheme_ok
}

struct GateOutcome {
    outcome: AnchorOutcome,
    chain: ChainState,
    subject_root: [u8; 32],
    /// Anchor evidence carries a PQ signature: a verified `0x06`
    /// ML-DSA-44 C2SP cosignature or a verified rail-B receipt (rail-B
    /// schemes are all PQ). `VERIFIED_ANCHORED_PQ` requires this — a
    /// classical-only anchor is a downgrade and can never reach the
    /// top grade.
    anchor_pq: bool,
}

/// Evaluate the evidence end-to-end: session-chain leg (cryptographic
/// DSSE verification + root binding), then the anchor receipt via the
/// kernel (`QorAnchorBundle` for any rail-B-bearing evidence so a
/// structural `rail_b` member can never satisfy a rail-B quorum).
fn evaluate(
    bundle: &Value,
    policy: &AnchorPolicy,
    trust: Option<&TrustFile>,
    anchor_only: bool,
) -> Result<GateOutcome, String> {
    let doc_val = if anchor_only {
        bundle.clone()
    } else {
        req_member_set(bundle, &["anchor", "session_envelope", "rail_b_receipt"])?;
        get(bundle, "anchor")?.clone()
    };
    let doc = parse_anchor_doc(&doc_val).map_err(|e| format!("anchor doc: {e:?}"))?;

    // Session-chain leg.
    let chain = if anchor_only {
        ChainState::Absent
    } else {
        match bundle.get("session_envelope") {
            None => ChainState::Absent,
            Some(env) => match trust {
                None => ChainState::Invalid, // envelope but no pinned signers
                Some(t) => match verify_session_envelope(env, &doc.session_root_sha256, t) {
                    Some(pq) => ChainState::Verified { pq },
                    None => ChainState::Invalid,
                },
            },
        }
    };

    // Subject binding: the doc's claimed `session_root_sha256` must
    // equal every checkpoint's embedded (signed) tree root — the
    // kernel's rail-A leg does not bind the two.
    let binding_ok = match &doc.checkpoint_texts {
        None => true,
        Some(texts) => texts.iter().all(|t| {
            qor_verify_core::anchor_v2::parse_checkpoint(t)
                .map(|cp| cp.root_hash == doc.session_root_sha256)
                .unwrap_or(false)
        }),
    };

    // Anchor-receipt leg. Any rail-B involvement routes through a real
    // `IotexRailBReceipt` (cryptographic delegate verification); a bare
    // structural `rail_b` member can never satisfy a rail-B quorum.
    let rail_b_needed = doc.rail_b.is_some() || policy.quorum != AnchorQuorum::RailA;
    let mut rail_b_pq = false;
    let outcome = if !binding_ok {
        AnchorOutcome::Failed
    } else if rail_b_needed {
        let proof_res = bundle
            .get("rail_b_receipt")
            .ok_or("rail_b evidence requires a signed rail_b_receipt".to_string())
            .and_then(build_rail_b_proof);
        match (proof_res, trust.and_then(|t| t.rail_b.clone())) {
            (Ok(proof), Some(rail_b_policy)) => {
                let fields_ok = match &doc.rail_b {
                    Some(m) => rail_b_fields_match(m, &proof),
                    None => true,
                };
                if !fields_ok {
                    AnchorOutcome::Failed
                } else {
                    let scheme_pq = proof.pq_scheme != AlgorithmId::Ed25519Strict;
                    let rb = IotexRailBReceipt { policy: rail_b_policy, proof };
                    let receipt = QorAnchorBundle {
                        rail_a: doc.checkpoint_texts.as_ref().map(|_| &doc),
                        rail_b: Some(&rb),
                    };
                    // PQ anchor credit ONLY for a rail-B leg that actually
                    // verified: `rail_b_ok` is true solely when every
                    // presented delegate signature passed `pq::verify`.
                    // A present-but-failed optional receipt can never lend
                    // PQ weight to a classical-only rail-A quorum.
                    match receipt.verify_anchor(policy) {
                        Ok(summary) => {
                            rail_b_pq = summary.rail_b_ok && scheme_pq;
                            AnchorOutcome::Verified
                        }
                        Err(_) => AnchorOutcome::Failed,
                    }
                }
            }
            _ => AnchorOutcome::Failed, // unsigned/unpinned rail-B: fail closed
        }
    } else {
        let receipt = QorAnchorBundle { rail_a: Some(&doc), rail_b: None };
        anchor_outcome(Some(&receipt), policy)
    };

    // PQ-signed anchor evidence: a rail-B receipt verified under a PQ
    // scheme, or a checkpoint cosigned by a `0x06` ML-DSA-44 trusted
    // witness. When the outcome is `Verified` every presented cosig has
    // already passed `verify_checkpoint_signature`, so a presented
    // `0x06` cosig IS verified PQ evidence.
    let rail_a_pq = doc.checkpoint_texts.as_ref().is_some_and(|texts| {
        texts.iter().any(|t| {
            qor_verify_core::anchor_v2::parse_checkpoint(t)
                .map(|cp| {
                    cp.signatures.iter().any(|s| {
                        policy.witnesses.iter().any(|w| {
                            w.key_name == s.key_name
                                && w.sig_type == SIG_TYPE_MLDSA44
                        })
                    })
                })
                .unwrap_or(false)
        })
    });

    Ok(GateOutcome {
        outcome,
        chain,
        subject_root: doc.session_root_sha256,
        anchor_pq: rail_a_pq || rail_b_pq,
    })
}

fn verdict_of(outcome: AnchorOutcome, chain: ChainState, anchor_pq: bool) -> VerdictCode {
    let session_pq = matches!(chain, ChainState::Verified { pq: true });
    let graded = match (outcome, chain) {
        (_, ChainState::Invalid) => VerdictCode::FailSigInvalid,
        (AnchorOutcome::Failed, _) => VerdictCode::FailAnchorQuorumUnmet,
        (_, ChainState::Absent) => VerdictCode::AbstainUncertain,
        (o, ChainState::Verified { .. }) => grade_chain_anchored(true, o, false),
    };
    // PQ gate: the top grade is a PQ-branded claim. A classical-only
    // session envelope or classical-only anchor evidence can never earn
    // it — that is a downgrade and fails closed.
    if graded == VerdictCode::VerifiedAnchoredPq && !(anchor_pq && session_pq) {
        return VerdictCode::FailDowngradeForbidden;
    }
    graded
}

#[cfg(feature = "fixture")]
fn emit_fixture(dir: &str) -> Result<(), String> {
    use ed25519_dalek::Signer;
    use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
    use fips204::{ml_dsa_44, ml_dsa_65};
    use qor_verify_core::anchor_v2::{
        compute_key_id, ed25519_cosigned_message, mldsa44_cosigned_message,
        SIG_TYPE_ED25519, SIG_TYPE_MLDSA44,
    };
    use qor_verify_core::pq::sha256_32;
    use qor_verify_core::{b64_encode, keyid_ascii, m_prime, RFC10073_LABEL};

    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {dir}: {e}"))?;
    let session_root = sha256_32(b"qorhub-t0277-session");

    // ---- Rail A checkpoint cosigned by a real ML-DSA-44 (0x06) witness. ----
    let origin = "qorhub.dev/anchor-log";
    let (size, ts) = (8u64, 1_798_000_000u64);
    let body = format!("{origin}\n{size}\n{}\n", b64_encode(&session_root));
    let seed44 = [0x42u8; 32];
    let (ml_pk, ml_sk) = ml_dsa_44::KG::keygen_from_seed(&seed44);
    let ml_pk = ml_pk.into_bytes();
    let msg = mldsa44_cosigned_message("wit-mldsa44", ts, origin, size, &session_root)
        .map_err(|e| format!("cosigned msg: {e:?}"))?;
    let sig = ml_sk
        .try_sign_with_seed(&seed44, &msg, b"")
        .map_err(|e| format!("ml-dsa-44 sign: {e}"))?;
    let mut blob = compute_key_id("wit-mldsa44", SIG_TYPE_MLDSA44, &ml_pk)
        .map_err(|e| format!("key_id: {e:?}"))?
        .to_vec();
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&sig);
    let checkpoint = format!("{body}\u{2014} wit-mldsa44 {}", b64_encode(&blob));

    let kid = compute_key_id("wit-mldsa44", SIG_TYPE_MLDSA44, &ml_pk)
        .map_err(|e| format!("key_id: {e:?}"))?;
    let root_hex = hex32(&session_root);
    let anchor_json = format!(
        "{{\"schema\":\"qor.anchor.v2\",\"session_root_sha256\":\"{root_hex}\",\"anchored_epoch\":\"7\",\"rail_a\":{{\"checkpoint_texts\":[{checkpoint:?}]}}}}"
    );

    // ---- Session envelopes (separate keys). Two signers are pinned in
    // trust: a hybrid-PQ `mldsa65-ed25519-sha512` (0x0201) composite and
    // a classical `ed25519-strict` key — the Ed25519-only bundle proves
    // the PQ gate can never be satisfied by classical-only evidence.
    let payload = format!("{{\"closed\":true,\"schema\":\"qor.session.v2\",\"seal_root\":\"{root_hex}\"}}");
    let mut pae = vec![0u8; qor_verify_core::dsse_v2::pae_len(
        SESSION_PAYLOAD_TYPE,
        payload.as_bytes(),
    )];
    let n = pae_write(SESSION_PAYLOAD_TYPE, payload.as_bytes(), &mut pae)
        .map_err(|e| format!("pae: {e:?}"))?;
    let pae = &pae[..n];
    let payload_b64u = b64url_encode(payload.as_bytes());

    let mut mp = [0u8; 127];
    let mp_n = m_prime(b"", pae, &mut mp).map_err(|e| format!("m_prime: {e:?}"))?;

    // Composite 0x0201: ML-DSA-65 (ctx = RFC10073 label) || Ed25519 over M'.
    let ml65_seed = [0x77u8; 32];
    let (cml_pk, cml_sk) = ml_dsa_65::KG::keygen_from_seed(&ml65_seed);
    let cml_pk = cml_pk.into_bytes();
    let cml_sig = cml_sk
        .try_sign_with_seed(&ml65_seed, &mp[..mp_n], RFC10073_LABEL)
        .map_err(|e| format!("ml-dsa-65 sign: {e}"))?;
    let ced_sk = ed25519_dalek::SigningKey::from_bytes(&[0x88u8; 32]);
    let ced_pk = ced_sk.verifying_key().to_bytes();
    let ced_sig = ced_sk.sign(&mp[..mp_n]).to_bytes();
    let mut composite_pk = cml_pk.to_vec();
    composite_pk.extend_from_slice(&ced_pk);
    let mut composite_sig = cml_sig.to_vec();
    composite_sig.extend_from_slice(&ced_sig);

    let mut kid_buf = [0u8; 96];
    let kid_len =
        keyid_ascii(AlgorithmId::MlDsa65Ed25519Rfc10073, &composite_pk, &mut kid_buf)
            .map_err(|e| format!("keyid: {e:?}"))?;
    let composite_keyid = core::str::from_utf8(&kid_buf[..kid_len])
        .map_err(|e| e.to_string())?
        .to_string();
    let composite_sig_b64u = b64url_encode(&composite_sig);
    let envelope_json = format!(
        "{{\"envelopeVersion\":\"qor.dsse.v2\",\"payload\":\"{payload_b64u}\",\"payloadEncoding\":\"base64url\",\"payloadType\":\"application/vnd.qorhub.session.v2+json\",\"signatures\":[{{\"alg\":\"mldsa65-ed25519-sha512\",\"keyid\":\"{composite_keyid}\",\"sig\":\"{composite_sig_b64u}\"}}]}}"
    );

    // Classical-only envelope over the same payload.
    let ssk = ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32]);
    let spk = ssk.verifying_key().to_bytes();
    let ssig = ssk.sign(pae);
    let kid_len = keyid_ascii(AlgorithmId::Ed25519Strict, &spk, &mut kid_buf)
        .map_err(|e| format!("keyid: {e:?}"))?;
    let ed_keyid = core::str::from_utf8(&kid_buf[..kid_len])
        .map_err(|e| e.to_string())?
        .to_string();
    let ed_sig_b64u = b64url_encode(&ssig.to_bytes());
    let ed_envelope_json = format!(
        "{{\"envelopeVersion\":\"qor.dsse.v2\",\"payload\":\"{payload_b64u}\",\"payloadEncoding\":\"base64url\",\"payloadType\":\"application/vnd.qorhub.session.v2+json\",\"signatures\":[{{\"alg\":\"ed25519-strict\",\"keyid\":\"{ed_keyid}\",\"sig\":\"{ed_sig_b64u}\"}}]}}"
    );

    let bundle_json =
        format!("{{\"anchor\":{anchor_json},\"session_envelope\":{envelope_json}}}");
    let bundle_ed25519_json =
        format!("{{\"anchor\":{anchor_json},\"session_envelope\":{ed_envelope_json}}}");

    // ---- Classical-only rail-A variant (Ed25519 0x04 cosig) carrying
    // a structural rail_b member plus an OPTIONAL rail_b_receipt whose
    // delegate signature is invalid. The receipt parses and its fields
    // match the doc member, but `verify_rail_b` fails — so it can never
    // grant PQ anchor credit (B2 round-4 negative).
    let ed_seed = [0x24u8; 32];
    let ed_wsk = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
    let ed_wpk = ed_wsk.verifying_key().to_bytes();
    let msg_ed = ed25519_cosigned_message(ts, &body);
    let sig_ed = ed_wsk.sign(&msg_ed);
    let mut blob_ed = compute_key_id("wit-ed25519", SIG_TYPE_ED25519, &ed_wpk)
        .map_err(|e| format!("key_id: {e:?}"))?
        .to_vec();
    blob_ed.extend_from_slice(&ts.to_be_bytes());
    blob_ed.extend_from_slice(&sig_ed.to_bytes());
    let checkpoint_ed = format!("{body}\u{2014} wit-ed25519 {}", b64_encode(&blob_ed));
    let kid_ed = compute_key_id("wit-ed25519", SIG_TYPE_ED25519, &ed_wpk)
        .map_err(|e| format!("key_id: {e:?}"))?;
    let fin_root = sha256_32(b"qorhub-t0277-finality");
    let fin_hex = hex32(&fin_root);
    let mba = "0x1212121212121212121212121212121212121212";
    let rail_b_member = format!(
        "{{\"chain_id\":4691,\"epoch\":\"77\",\"block_height\":\"91000001\",\"session_root_sha256\":\"{root_hex}\",\"finality_checkpoint_sha256\":\"{fin_hex}\",\"mba_address\":\"{mba}\",\"pq_scheme\":\"ml-dsa-65\"}}"
    );
    let anchor_ed_json = format!(
        "{{\"schema\":\"qor.anchor.v2\",\"session_root_sha256\":\"{root_hex}\",\"anchored_epoch\":\"7\",\"rail_a\":{{\"checkpoint_texts\":[{checkpoint_ed:?}]}},\"rail_b\":{rail_b_member}}}"
    );

    // Pinned rail-B delegate (ml-dsa-65) — the receipt presents its
    // key_id but a signature that can never pass `pq::verify`.
    let dseed = [0x55u8; 32];
    let (dpk, _dsk) = ml_dsa_65::KG::keygen_from_seed(&dseed);
    let dpk = dpk.into_bytes();
    let d_kid = key_thumbprint(AlgorithmId::MlDsa65, &dpk)
        .map_err(|e| format!("delegate thumbprint: {e:?}"))?;
    let bad_sig = b64_encode(&vec![0xaau8; AlgorithmId::MlDsa65.sig_len()]);
    let d_kid_hex = hex32(&d_kid);
    let rail_b_receipt = format!(
        "{{\"chain_id\":4691,\"epoch\":\"77\",\"block_height\":\"91000001\",\"session_root_sha256\":\"{root_hex}\",\"finality_checkpoint_sha256\":\"{fin_hex}\",\"mba_address\":\"{mba}\",\"pq_scheme\":\"ml-dsa-65\",\"signatures\":[{{\"key_id_hex\":\"{d_kid_hex}\",\"signature_b64\":\"{bad_sig}\"}}]}}"
    );
    let bundle_bad_railb_json = format!(
        "{{\"anchor\":{anchor_ed_json},\"session_envelope\":{envelope_json},\"rail_b_receipt\":{rail_b_receipt}}}"
    );

    let pk_b64 = b64_encode(&ml_pk);
    let kid_hex = hex32(&kid);
    let policy_json = format!(
        "{{\"schema\":\"qor.anchor_policy.v2\",\"policy_id\":\"t0277-fixture\",\"quorum\":\"RailA\",\"trusted_c2sp_witnesses\":[{{\"key_name\":\"wit-mldsa44\",\"sig_type\":6,\"public_key_b64\":\"{pk_b64}\",\"key_id_hex\":\"{kid_hex}\"}}],\"trusted_scitt_keys\":[],\"min_c2sp_cosignatures\":1,\"rail_b_chain_ids\":[],\"equivocation_action\":\"REJECT\",\"split_view_action\":\"REJECT\"}}"
    );
    let ed_wpk_b64 = b64_encode(&ed_wpk);
    let kid_ed_hex = hex32(&kid_ed);
    let policy_ed25519_json = format!(
        "{{\"schema\":\"qor.anchor_policy.v2\",\"policy_id\":\"t0277-fixture-ed\",\"quorum\":\"RailA\",\"trusted_c2sp_witnesses\":[{{\"key_name\":\"wit-ed25519\",\"sig_type\":4,\"public_key_b64\":\"{ed_wpk_b64}\",\"key_id_hex\":\"{kid_ed_hex}\"}}],\"trusted_scitt_keys\":[],\"min_c2sp_cosignatures\":1,\"rail_b_chain_ids\":[4691],\"equivocation_action\":\"REJECT\",\"split_view_action\":\"REJECT\"}}"
    );

    let cpk_b64 = b64_encode(&composite_pk);
    let spk_b64 = b64_encode(&spk);
    let dpk_b64 = b64_encode(&dpk);
    let trust_json = format!(
        "{{\"schema\":\"qor.gate_trust.v1\",\"session_signers\":[{{\"keyid\":\"{composite_keyid}\",\"alg\":\"mldsa65-ed25519-sha512\",\"public_key_b64\":\"{cpk_b64}\"}},{{\"keyid\":\"{ed_keyid}\",\"alg\":\"ed25519-strict\",\"public_key_b64\":\"{spk_b64}\"}}],\"rail_b_chain_ids\":[4691],\"rail_b_quorum\":\"1\",\"rail_b_delegates\":[{{\"key_id_hex\":\"{d_kid_hex}\",\"alg\":\"ml-dsa-65\",\"public_key_b64\":\"{dpk_b64}\"}}]}}"
    );

    std::fs::write(format!("{dir}/bundle.json"), &bundle_json).map_err(|e| e.to_string())?;
    std::fs::write(format!("{dir}/bundle_ed25519.json"), &bundle_ed25519_json)
        .map_err(|e| e.to_string())?;
    std::fs::write(format!("{dir}/bundle_bad_railb.json"), &bundle_bad_railb_json)
        .map_err(|e| e.to_string())?;
    std::fs::write(format!("{dir}/anchor.json"), &anchor_json).map_err(|e| e.to_string())?;
    std::fs::write(format!("{dir}/policy.json"), &policy_json).map_err(|e| e.to_string())?;
    std::fs::write(format!("{dir}/policy_ed25519.json"), &policy_ed25519_json)
        .map_err(|e| e.to_string())?;
    std::fs::write(format!("{dir}/trust.json"), &trust_json).map_err(|e| e.to_string())?;
    println!("wrote {dir}/{{bundle,bundle_ed25519,bundle_bad_railb,anchor,policy,policy_ed25519,trust}}.json");
    Ok(())
}

/// Unpadded base64url encoder (fixture emission only — the verifier
/// decodes via the kernel `b64url_decode`).
#[cfg(feature = "fixture")]
fn b64url_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len() * 4 / 3 + 3);
    let mut chunks = data.chunks_exact(3);
    for c in &mut chunks {
        let v = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | c[2] as u32;
        out.push(A[(v >> 18) as usize & 63] as char);
        out.push(A[(v >> 12) as usize & 63] as char);
        out.push(A[(v >> 6) as usize & 63] as char);
        out.push(A[v as usize & 63] as char);
    }
    match chunks.remainder() {
        [a] => {
            let v = (*a as u32) << 16;
            out.push(A[(v >> 18) as usize & 63] as char);
            out.push(A[(v >> 12) as usize & 63] as char);
        }
        [a, b] => {
            let v = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(A[(v >> 18) as usize & 63] as char);
            out.push(A[(v >> 12) as usize & 63] as char);
            out.push(A[(v >> 6) as usize & 63] as char);
        }
        _ => {}
    }
    out
}

fn run() -> Result<u8, String> {
    let mut evidence: Option<String> = None;
    let mut anchor_only = false;
    let mut policy_path: Option<String> = None;
    let mut out_vsa: Option<String> = None;
    let mut trust_path: Option<String> = None;
    #[allow(unused_mut)]
    let mut fixture_dir: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--bundle" => {
                if evidence.is_some() {
                    usage();
                }
                evidence = Some(args.next().unwrap_or_else(|| usage()));
            }
            "--anchor" => {
                if evidence.is_some() {
                    usage();
                }
                anchor_only = true;
                evidence = Some(args.next().unwrap_or_else(|| usage()));
            }
            "--policy" => policy_path = Some(args.next().unwrap_or_else(|| usage())),
            "--out-vsa" => out_vsa = Some(args.next().unwrap_or_else(|| usage())),
            "--trust" => trust_path = Some(args.next().unwrap_or_else(|| usage())),
            #[cfg(feature = "fixture")]
            "--emit-fixture" => fixture_dir = Some(args.next().unwrap_or_else(|| usage())),
            _ => usage(),
        }
    }

    #[cfg(feature = "fixture")]
    if let Some(d) = fixture_dir {
        // Sole argument: fixture emission never mixes with verification.
        if evidence.is_some() || policy_path.is_some() || out_vsa.is_some() || trust_path.is_some()
        {
            usage();
        }
        return emit_fixture(&d).map(|_| 0);
    }
    #[cfg(not(feature = "fixture"))]
    let _ = fixture_dir;

    let (evidence_path, policy_path, out_vsa) = match (evidence, policy_path, out_vsa) {
        (Some(e), Some(p), Some(o)) => (e, p, o),
        _ => usage(),
    };
    if !anchor_only && trust_path.is_none() {
        usage(); // --bundle requires pinned trust inputs
    }

    // Single policy byte snapshot: hash + parse the same bytes.
    let policy_bytes = std::fs::read(&policy_path).map_err(|e| format!("read policy: {e}"))?;
    let policy_sha = sha256_hex(&policy_bytes);
    let policy = load_policy_json(&policy_bytes).map_err(|e| format!("policy: {e:?}"))?;

    let trust = match &trust_path {
        Some(t) => Some(load_trust(
            &std::fs::read(t).map_err(|e| format!("read trust: {e}"))?,
        )?),
        None => None,
    };

    let raw = std::fs::read(&evidence_path).map_err(|e| format!("read evidence: {e}"))?;
    let doc_val = parse_strict(&raw).map_err(|e| format!("parse evidence: {e:?}"))?;

    let gate = evaluate(&doc_val, &policy, trust.as_ref(), anchor_only)?;
    let verdict = verdict_of(gate.outcome, gate.chain, gate.anchor_pq);
    let pass = verdict == VerdictCode::VerifiedAnchoredPq;

    let subject_name = std::path::Path::new(&evidence_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| evidence_path.clone());
    emit_vsa(
        &out_vsa,
        &subject_name,
        &hex32(&gate.subject_root),
        &policy_path,
        &policy_sha,
        verdict,
        pass,
    )?;

    eprintln!("verdict: {}", verdict.name());
    Ok(if pass { 0 } else { 1 })
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("qor_verify_cli: {e}");
            ExitCode::from(2)
        }
    }
}
