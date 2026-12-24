//! T-0273 conformance: 100% of the applicable `anchor_v2_vectors.json`
//! corpus (39 anchor vectors: checkpoints 12, envelopes 11, receipts 4,
//! policy 12; the 10 x402 rows are out of scope for `qor-verify-core`),
//! real cryptographically-signed C2SP `0x06` ML-DSA-44 / `0x04`
//! Ed25519 checkpoint cosignature verification, and evidence-gated
//! `VERIFIED_ANCHORED_PQ` non-inflation (T-0258 SHOULD).

use ed25519_dalek::Signer;
#[cfg(not(miri))]
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
#[cfg(not(miri))]
use fips204::ml_dsa_44;
use qor_verify_core::*;

#[cfg(not(miri))]
const CORPUS: &[u8] =
    include_bytes!("../../../docs/specs/v2/vectors/anchor_v2_vectors.json");
#[cfg(miri)]
const CORPUS: &[u8] =
    include_bytes!("fixtures/anchor_v2_miri_vectors.json");

fn corpus() -> Value {
    static CACHED: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            let raw: Vec<u8> = CORPUS.iter().copied().filter(|b| *b != b'\r').collect();
            parse_strict(&raw).expect("corpus parses under strict JCS")
        })
        .clone()
}

fn witness_from(doc: &Value, name: &str) -> TrustedWitness {
    let w = doc
        .get("witnesses")
        .and_then(|ws| ws.get(name))
        .unwrap_or_else(|| panic!("witness {name} in corpus"));
    TrustedWitness {
        key_name: name.to_string(),
        sig_type: w.get("sig_type").and_then(|v| v.as_int()).unwrap() as u8,
        public_key: b64_decode_strict(
            w.get("public_key_b64").and_then(|v| v.as_str()).unwrap(),
        )
        .unwrap(),
    }
}

fn run_vector(doc: &Value, vec: &Value) -> Result<(), VerifyError> {
    match vec.get("kind").and_then(|v| v.as_str()).unwrap() {
        "checkpoint" => {
            let names: Vec<&str> = vec
                .get("witnesses")
                .and_then(|v| v.as_array())
                .unwrap()
                .iter()
                .map(|n| n.as_str().unwrap())
                .collect();
            let ws: Vec<TrustedWitness> =
                names.iter().map(|n| witness_from(doc, n)).collect();
            verify_checkpoint_witnesses(
                vec.get("checkpoint_text").and_then(|v| v.as_str()).unwrap(),
                &ws,
            )
            .map(|_| ())
        }
        "envelope" => validate_hash_envelope(vec.get("envelope").unwrap()).map(|_| ()),
        "receipt" => validate_cose_receipt(vec.get("receipt").unwrap()).map(|_| ()),
        "policy" => {
            // T-0272 fixtures carry opaque signature bytes — the corpus
            // exercises the structural-only path; production callers go
            // through `evaluate_anchor_policy` (real crypto).
            let anchor = parse_anchor_doc(vec.get("anchor").unwrap())?;
            let policy = parse_anchor_policy(vec.get("policy").unwrap())?;
            evaluate_anchor_policy_structural(&anchor, &policy).map(|_| ())
        }
        kind => panic!("unexpected vector kind {kind}"),
    }
}

#[test]
fn anchor_vectors_39_all() {
    let doc = corpus();
    let vecs = doc.get("vectors").and_then(|v| v.as_array()).unwrap();
    let (mut seen, mut kinds) = (0usize, [0usize; 4]);
    #[cfg(miri)]
    let mut seen_kind_expect = [[false; 2]; 4];
    for v in vecs {
        let kind = v.get("kind").and_then(|x| x.as_str()).unwrap();
        if kind == "x402" {
            continue; // Layer-3 settlement vectors — not kernel scope
        }
        let expect = v.get("expect").and_then(|x| x.as_str()).unwrap() == "PASS";
        let kind_idx = match kind {
            "checkpoint" => 0,
            "envelope" => 1,
            "receipt" => 2,
            _ => 3,
        };
        #[cfg(miri)]
        {
            let slot = usize::from(expect);
            if seen_kind_expect[kind_idx][slot] {
                continue;
            }
            seen_kind_expect[kind_idx][slot] = true;
        }
        let name = v.get("name").and_then(|x| x.as_str()).unwrap();
        let got = run_vector(&doc, v);
        assert_eq!(got.is_ok(), expect, "vector {name} ({kind})");
        seen += 1;
        kinds[kind_idx] += 1;
    }
    #[cfg(not(miri))]
    {
        assert_eq!(seen, 39, "every anchor vector executes");
        assert_eq!(kinds, [12, 11, 4, 12], "checkpoints/envelopes/receipts/policy");
    }
    #[cfg(miri)]
    {
        assert_eq!(seen, 8, "one PASS and one FAIL vector per anchor kind under Miri");
        assert_eq!(kinds, [2, 2, 2, 2]);
    }
}

/// Fabricate a syntactically valid sig line for `w` (opaque fixture
/// bytes — exercises the structural path, like the corpus fixtures).
fn fixture_sig_line(w: &TrustedWitness, ts: u64) -> String {
    let kid = compute_key_id(&w.key_name, w.sig_type, &w.public_key).unwrap();
    let mut blob = Vec::with_capacity(4 + cosig_body_len(w.sig_type).unwrap());
    blob.extend_from_slice(&kid);
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.resize(4 + cosig_body_len(w.sig_type).unwrap(), 0xAA);
    format!("\u{2014} {} {}", w.key_name, b64_encode(&blob))
}

/// `min_c2sp_cosignatures` is enforced on EVERY checkpoint (T-0272
/// SHOULD fix): a tail checkpoint carrying only one cosignature must
/// sink the Rail A quorum even when the leading checkpoint meets it.
#[test]
fn min_cosig_per_checkpoint_not_last_only() {
    let doc = corpus();
    let a = witness_from(&doc, "witness-alpha");
    let b = witness_from(&doc, "witness-beta");
    let root = b64_encode(&[7u8; 32]);
    let weak = format!(
        "qorhub.dev/anchor-log\n41\n{root}\n{}",
        fixture_sig_line(&a, 1_798_000_000)
    );
    let strong = format!(
        "qorhub.dev/anchor-log\n42\n{root}\n{}\n{}",
        fixture_sig_line(&a, 1_798_000_001),
        fixture_sig_line(&b, 1_798_000_001)
    );
    let policy = AnchorPolicy {
        quorum: AnchorQuorum::RailA,
        witnesses: vec![a, b],
        trusted_scitt_kids: vec![],
        min_c2sp_cosignatures: 2,
        rail_b_chain_ids: vec![],
    };
    let anchor = AnchorDoc {
        session_root_sha256: [0u8; 32],
        anchored_epoch: 1,
        checkpoint_texts: Some(vec![weak, strong]),
        hash_envelope: None,
        scitt_receipt: None,
        rfc3161: None,
        ots: None,
        rail_b: None,
    };
    assert!(
        matches!(
            evaluate_anchor_policy_structural(&anchor, &policy),
            Err(VerifyError::SchemaError)
        ),
        "weak tail checkpoint cannot ride the strong head's quorum"
    );
    // Control: both checkpoints meeting the quorum passes.
    let strong1 = format!(
        "qorhub.dev/anchor-log\n41\n{root}\n{}\n{}",
        fixture_sig_line(&policy.witnesses[0], 1_798_000_000),
        fixture_sig_line(&policy.witnesses[1], 1_798_000_000)
    );
    let strong2 = format!(
        "qorhub.dev/anchor-log\n42\n{root}\n{}\n{}",
        fixture_sig_line(&policy.witnesses[0], 1_798_000_001),
        fixture_sig_line(&policy.witnesses[1], 1_798_000_001)
    );
    let anchor2 = AnchorDoc {
        checkpoint_texts: Some(vec![strong1, strong2]),
        ..anchor
    };
    evaluate_anchor_policy_structural(&anchor2, &policy)
        .expect("both quorum-bearing checkpoints pass");
}

/// Envelope `unprotected` is closed strictly to `{394}` (T-0272 SHOULD
/// fix): unknown unprotected labels — not merely `258..260` — reject.
#[test]
fn envelope_unprotected_closed_to_394() {
    let doc = corpus();
    let vecs = doc.get("vectors").and_then(|v| v.as_array()).unwrap();
    let env = vecs
        .iter()
        .find(|v| v.get("name").and_then(|x| x.as_str()) == Some("env_ok"))
        .unwrap()
        .get("envelope")
        .unwrap();
    let Value::Object(rows) = env else { panic!("envelope object") };
    let with_unprot = |unprot: Value| -> Value {
        let mut r: Vec<(String, Value)> = rows
            .iter()
            .filter(|(k, _)| k != "unprotected")
            .cloned()
            .collect();
        r.push(("unprotected".to_string(), unprot));
        Value::Object(r)
    };
    let forged = with_unprot(Value::Object(vec![("999".to_string(), Value::Int(1))]));
    assert!(
        matches!(validate_hash_envelope(&forged), Err(VerifyError::SchemaError)),
        "arbitrary unprotected label rejected"
    );
    // Receipts under 394 remain the only tolerated unprotected label.
    let forged394 = with_unprot(Value::Object(vec![(
        "394".to_string(),
        Value::Array(vec![Value::Object(vec![])]),
    )]));
    assert!(
        matches!(validate_hash_envelope(&forged394), Err(VerifyError::SchemaError)),
        "394 items must themselves be valid COSE receipts"
    );
}

/// Real cryptographically-signed checkpoint (ML-DSA-44 `0x06` +
/// Ed25519 `0x04` cosigners over the same tree_size-42 checkpoint)
/// with its trusted-witness set — shared by the signature-verification,
/// quorum, and verdict tests.
fn real_signed_checkpoint() -> (String, Vec<TrustedWitness>) {
    let origin = "qorhub.dev/anchor-log";
    let size = 42u64;
    let ts = 1_798_000_000u64;
    let root = sha256_32(b"qorhub-session-root");
    let body_text = format!("{origin}\n{size}\n{}\n", b64_encode(&root));

    // --- 0x06 ML-DSA-44 ---
    #[cfg(not(miri))]
    let (ml_pk, sig) = {
        let seed44 = [0x42u8; 32];
        let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed44);
        let pk_b = pk.into_bytes().to_vec();
        let msg = mldsa44_cosigned_message("wit-mldsa", ts, origin, size, &root).unwrap();
        let s = sk.try_sign_with_seed(&seed44, &msg, b"").unwrap().to_vec();
        (pk_b, s)
    };
    #[cfg(miri)]
    let (ml_pk, sig) = {
        const FIX: &str = include_str!("fixtures/pq_v2_miri_signed.tsv");
        let (pk_s, sig_s) = FIX
            .lines()
            .find_map(|l| {
                let mut p = l.split('\t');
                match (p.next(), p.next(), p.next()) {
                    (Some("ANCHOR_MLDSA44"), Some(pk), Some(sg)) => Some((pk, sg)),
                    _ => None,
                }
            })
            .expect("ANCHOR_MLDSA44 fixture");
        let mut pk_b = vec![0u8; qor_verify_core::dsse_v2::b64url_decoded_len(pk_s.as_bytes()).unwrap()];
        let n1 = qor_verify_core::dsse_v2::b64url_decode(pk_s.as_bytes(), &mut pk_b).unwrap();
        pk_b.truncate(n1);
        let mut sig_b = vec![0u8; qor_verify_core::dsse_v2::b64url_decoded_len(sig_s.as_bytes()).unwrap()];
        let n2 = qor_verify_core::dsse_v2::b64url_decode(sig_s.as_bytes(), &mut sig_b).unwrap();
        sig_b.truncate(n2);
        (pk_b, sig_b)
    };
    let mut blob = compute_key_id("wit-mldsa", SIG_TYPE_MLDSA44, &ml_pk).unwrap().to_vec();
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&sig);
    let text_ml = format!("{body_text}\u{2014} wit-mldsa {}", b64_encode(&blob));

    // --- 0x04 Ed25519 ---
    let ed_seed = [0x24u8; 32];
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
    let ed_pk = ed_sk.verifying_key().to_bytes();
    let msg_ed = ed25519_cosigned_message(ts, &body_text);
    let sig_ed = ed_sk.sign(&msg_ed);
    let mut blob_ed =
        compute_key_id("wit-ed25519", SIG_TYPE_ED25519, &ed_pk).unwrap().to_vec();
    blob_ed.extend_from_slice(&ts.to_be_bytes());
    blob_ed.extend_from_slice(&sig_ed.to_bytes());
    let text_both =
        format!("{text_ml}\n\u{2014} wit-ed25519 {}", b64_encode(&blob_ed));

    let witnesses = vec![
        TrustedWitness {
            key_name: "wit-mldsa".to_string(),
            sig_type: SIG_TYPE_MLDSA44,
            public_key: ml_pk.to_vec(),
        },
        TrustedWitness {
            key_name: "wit-ed25519".to_string(),
            sig_type: SIG_TYPE_ED25519,
            public_key: ed_pk.to_vec(),
        },
    ];
    (text_both, witnesses)
}

/// Real cryptographic cosignatures: an ML-DSA-44 (`0x06`) and an
/// Ed25519 (`0x04`) checkpoint, each verified end-to-end through
/// `verify_checkpoint_signature`, plus tamper rejections.
#[test]
fn real_pq_signed_cosignatures_verify() {
    let (text_both, witnesses) = real_signed_checkpoint();
    let ts = 1_798_000_000u64;
    let cp = verify_checkpoint_witnesses(&text_both, &witnesses).unwrap();
    assert_eq!(cp.cosigned_by.len(), 2);
    for sig in &cp.signatures {
        let w = witnesses.iter().find(|w| w.key_name == sig.key_name).unwrap();
        assert_eq!(
            verify_checkpoint_signature(&cp, sig, w),
            Ok(ts),
            "{} cosignature verifies cryptographically",
            sig.key_name
        );
    }

    // Tamper: flip one ML-DSA signature byte -> BAD_SIGNATURE.
    let mut forged = cp.signatures[0].clone();
    let n = forged.body.len();
    forged.body[n - 1] ^= 0x01;
    assert_eq!(
        verify_checkpoint_signature(&cp, &forged, &witnesses[0]),
        Err(VerifyError::BadSignature)
    );
    // Wrong root hash: verify against a different checkpoint context.
    let mut cp2 = cp.clone();
    cp2.root_hash[0] ^= 0xFF;
    assert_eq!(
        verify_checkpoint_signature(&cp2, &cp.signatures[0], &witnesses[0]),
        Err(VerifyError::BadSignature),
        "ML-DSA cosig binds the subtree root"
    );
    // Ed25519: timestamp in the body must equal the signed `time` line.
    let mut forged_ed = cp.signatures[1].clone();
    forged_ed.body[..8].copy_from_slice(&(ts + 1).to_be_bytes());
    assert_eq!(
        verify_checkpoint_signature(&cp, &forged_ed, &witnesses[1]),
        Err(VerifyError::BadSignature),
        "Ed25519 cosig binds its timestamp"
    );
}

/// `CosignedSubtree` byte layout: label(12) || len8(name) || name ||
/// u64be(ts) || len8(origin) || origin || u64be(0) || u64be(size) ||
/// root[32].
#[test]
fn cosigned_subtree_layout() {
    let m = mldsa44_cosigned_message("wit", 0x0102_0304_0506_0708, "org", 42, &[0xBB; 32])
        .unwrap();
    let expect_len = 12 + 1 + 3 + 8 + 1 + 3 + 8 + 8 + 32;
    assert_eq!(m.len(), expect_len);
    assert_eq!(&m[..12], b"subtree/v1\n\0");
    assert_eq!(m[12], 3);
    assert_eq!(&m[13..16], b"wit");
    assert_eq!(&m[16..24], &0x0102_0304_0506_0708u64.to_be_bytes());
    assert_eq!(m[24], 3);
    assert_eq!(&m[25..28], b"org");
    assert_eq!(&m[28..36], &0u64.to_be_bytes());
    assert_eq!(&m[36..44], &42u64.to_be_bytes());
    assert_eq!(&m[44..], &[0xBB; 32]);
    let e = ed25519_cosigned_message(1679315147, "origin\n42\nAAAA\n");
    assert_eq!(
        core::str::from_utf8(&e).unwrap(),
        "cosignature/v1\ntime 1679315147\norigin\n42\nAAAA\n"
    );
}

/// Evidence-gated verdicts (T-0258 SHOULD, T-0273 Round-2):
/// `VERIFIED_ANCHORED_PQ` only when a cryptographically verified
/// `AnchorReceipt` exists; forged signature bytes degrade to
/// `FAIL_ANCHOR_QUORUM_UNMET`, absent evidence to the unanchored
/// band — never above it.
#[test]
fn verdict_anchor_evidence_gated() {
    let (text, witnesses) = real_signed_checkpoint();
    let anchor = AnchorDoc {
        session_root_sha256: sha256_32(b"qorhub-session-root"),
        anchored_epoch: 1_798_000_000,
        checkpoint_texts: Some(vec![text]),
        hash_envelope: None,
        scitt_receipt: None,
        rfc3161: None,
        ots: None,
        rail_b: None,
    };
    let policy = AnchorPolicy {
        witnesses,
        min_c2sp_cosignatures: 2,
        quorum: AnchorQuorum::RailA,
        trusted_scitt_kids: Vec::new(),
        rail_b_chain_ids: Vec::new(),
    };

    // Real verified anchor -> VERIFIED_ANCHORED_PQ.
    #[cfg(not(miri))]
    evaluate_anchor_policy(&anchor, &policy).expect("real signed quorum verifies");
    assert_eq!(
        grade_chain_with_anchor(true, Some(&anchor), &policy, false),
        VerdictCode::VerifiedAnchoredPq
    );
    // Missing anchor evidence -> never above UNANCHORED.
    assert_eq!(
        grade_chain_with_anchor(true, None, &policy, false),
        VerdictCode::CryptographicChainValidUnanchored
    );
    assert_eq!(
        grade_chain_with_anchor(true, None, &policy, true),
        VerdictCode::VerifiedLocalHardwareOnly
    );
    // One flipped signature byte -> quorum fails closed, never
    // elevates (T-0273 Round-2 B1).
    let forged_text = flip_last_sig_byte(anchor.checkpoint_texts.as_ref().unwrap()[0].as_str());
    let forged = AnchorDoc {
        checkpoint_texts: Some(vec![forged_text]),
        ..anchor.clone()
    };
    #[cfg(not(miri))]
    assert!(
        evaluate_anchor_policy(&forged, &policy).is_err(),
        "flipped signature byte must fail the production quorum path"
    );
    assert_eq!(
        grade_chain_with_anchor(true, Some(&forged), &policy, false),
        VerdictCode::FailAnchorQuorumUnmet,
        "flipped signature byte degrades to honest FAIL, never VERIFIED_ANCHORED_PQ"
    );
    // Broken chain never elevates regardless of anchor.
    assert_eq!(
        grade_chain_with_anchor(false, Some(&anchor), &policy, true),
        VerdictCode::FailSigInvalid
    );
    // anchor_outcome mirrors the three-way split.
    assert_eq!(anchor_outcome(None, &policy), AnchorOutcome::Absent);
    #[cfg(not(miri))]
    {
        assert_eq!(anchor_outcome(Some(&anchor), &policy), AnchorOutcome::Verified);
        assert_eq!(anchor_outcome(Some(&forged), &policy), AnchorOutcome::Failed);
    }
}

/// Flip the final byte of the last `— <name> <b64>` cosignature line's
/// decoded blob, re-encoding it back into the checkpoint text.
fn flip_last_sig_byte(text: &str) -> String {
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    let last = lines.last().unwrap().clone();
    let (name, b64) = last.strip_prefix("\u{2014} ").unwrap().split_once(' ').unwrap();
    let mut blob = b64_decode_strict(b64).unwrap();
    let n = blob.len();
    blob[n - 1] ^= 0x01;
    *lines.last_mut().unwrap() = format!("\u{2014} {name} {}", b64_encode(&blob));
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// T-0295: BTreeSet duplicate-signer tracking + signature-line cap
// ---------------------------------------------------------------------------

fn checkpoint_with_signers(names: &[String]) -> String {
    let root = b64_encode(&sha256_32(b"qorhub-session-root"));
    let mut text = format!("qorhub.dev/anchor-log\n7\n{root}\n");
    for name in names {
        // Structurally valid line: 4-byte key_id + 8-byte body (>= 5 bytes).
        text.push_str(&format!("\u{2014} {name} {}\n", b64_encode(&[0xABu8; 12])));
    }
    text
}

fn signer_names(count: usize) -> Vec<String> {
    (0..count).map(|i| format!("witness-{i}")).collect()
}

#[test]
fn checkpoint_signature_line_cap_boundary_is_exact_t0295() {
    let cap = anchor_v2::MAX_CHECKPOINT_SIGNATURE_LINES;
    assert_eq!(cap, 1024);
    let ok = parse_checkpoint(&checkpoint_with_signers(&signer_names(cap)))
        .expect("checkpoint with exactly the cap of signature lines parses");
    assert_eq!(ok.signatures.len(), cap);
    assert_eq!(
        parse_checkpoint(&checkpoint_with_signers(&signer_names(cap + 1))).unwrap_err(),
        VerifyError::ParseError
    );
}

#[test]
fn checkpoint_duplicate_signer_detection_stays_exact_t0295() {
    #[cfg(not(miri))]
    let cap = anchor_v2::MAX_CHECKPOINT_SIGNATURE_LINES;
    #[cfg(miri)]
    let cap = 32usize;
    // Adjacent and distant duplicates both reject with ParseError.
    assert_eq!(
        parse_checkpoint(&checkpoint_with_signers(&["a".into(), "a".into()])).unwrap_err(),
        VerifyError::ParseError
    );
    let mut distant = signer_names(cap);
    distant[cap - 1] = distant[0].clone();
    assert_eq!(
        parse_checkpoint(&checkpoint_with_signers(&distant)).unwrap_err(),
        VerifyError::ParseError
    );
    // A duplicate inside an over-cap checkpoint is still ParseError.
    #[cfg(not(miri))]
    {
        let mut over = signer_names(cap + 1);
        over[cap] = over[3].clone();
        assert_eq!(
            parse_checkpoint(&checkpoint_with_signers(&over)).unwrap_err(),
            VerifyError::ParseError
        );
    }
    // Distinct signers below the cap still parse.
    let distinct = parse_checkpoint(&checkpoint_with_signers(&signer_names(3))).unwrap();
    assert_eq!(distinct.signatures.len(), 3);
}
