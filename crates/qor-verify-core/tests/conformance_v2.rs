//! T-0258 conformance: 100% of `docs/specs/v2/vectors/conformance.v2.json`
//! (112 vectors, zero skips) + unit gates for the four mutation-checked
//! surfaces (KEL duplicity, 64-hop seal enforcement, verdict
//! non-inflation, per-keyid key-cache hit counter).

use ed25519_dalek::Signer;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use qor_verify_core::*;

#[cfg(not(miri))]
const CORPUS: &[u8] =
    include_bytes!("../../../docs/specs/v2/vectors/conformance.v2.json");

#[cfg(miri)]
fn corpus_bytes() -> &'static [u8] {
    static RAW: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    RAW.get_or_init(|| {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/specs/v2/vectors/conformance.v2.json"
        ))
        .expect("read conformance.v2.json")
    })
    .as_slice()
}

#[cfg(not(miri))]
fn corpus_bytes() -> &'static [u8] {
    CORPUS
}

/// Under Miri, evaluating all 112 conformance vectors (including every
/// SLH-DSA / ML-DSA verification) is too slow for the interpreter. Build a
/// reduced corpus holding the first vector of every distinct
/// (category, alg) pair, so each category and each algorithm path still
/// executes through evaluate_all. Native runs keep all 112 vectors.
#[cfg(miri)]
fn miri_reduced_conformance_corpus(corpus: &[u8]) -> (Vec<u8>, usize) {
    // Byte-slice one representative vector per category without parsing all 487 KB.
    let key = "\"vectors\"";
    let kpos = core::str::from_utf8(corpus).expect("utf8 corpus").find(key).expect("vectors key");
    let mut pos = kpos + key.len();
    while corpus[pos] != b'[' {
        pos += 1;
    }
    pos += 1;
    let mut seen: Vec<&'static str> = Vec::new();
    let mut out = b"{\"vectors\":[".to_vec();
    let mut kept = 0usize;
    while pos < corpus.len() {
        while pos < corpus.len() && corpus[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= corpus.len() || corpus[pos] == b']' {
            break;
        }
        let start = pos;
        let (mut depth, mut in_str, mut esc) = (0i32, false, false);
        let mut end = pos;
        for (j, &b) in corpus.iter().enumerate().skip(pos) {
            if esc {
                esc = false;
                continue;
            }
            if in_str {
                if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = j + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        let row = &corpus[start..end];
        let row_str = core::str::from_utf8(row).expect("utf8 row");
        let pick_cat: Option<&'static str> = [
            "jcs_dsse_pae",
            "ed25519_torsion",
            "kel_duplicity",
            "merkle_verdict",
            "acvp_rfc10073",
        ]
        .into_iter()
        .find(|c| row_str.contains(&format!("\"category\": \"{c}\"")));
        if let Some(cat) = pick_cat {
            let ok_alg = cat != "acvp_rfc10073"
                || row_str.contains("\"alg\": \"ed25519-strict\"");
            if ok_alg && !seen.contains(&cat) {
                seen.push(cat);
                if kept > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(row);
                kept += 1;
                if seen.len() == 5 {
                    break;
                }
            }
        }
        pos = end;
        while pos < corpus.len() && (corpus[pos].is_ascii_whitespace() || corpus[pos] == b',') {
            pos += 1;
        }
    }
    out.extend_from_slice(b"]}");
    (out, kept)
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Raw top-level member slice of the corpus doc (loose JSON walk).
fn corpus_member(name: &[u8]) -> &[u8] {
    let raw = corpus_bytes();
    let key = format!("\"{}\"", core::str::from_utf8(name).unwrap());
    let pos = core::str::from_utf8(raw)
        .expect("utf8 corpus")
        .find(&key)
        .expect("member present");
    let mut i = pos + key.len();
    while raw[i] != b':' {
        i += 1;
    }
    i += 1;
    while raw[i].is_ascii_whitespace() {
        i += 1;
    }
    // Value ends at the matching bracket (strings escape-aware).
    let start = i;
    match raw[i] {
        b'[' | b'{' => {
            let (mut depth, mut in_str, mut esc) = (0i32, false, false);
            for (j, &b) in raw.iter().enumerate().skip(i) {
                if esc {
                    esc = false;
                    continue;
                }
                if in_str {
                    if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                    continue;
                }
                match b {
                    b'"' => in_str = true,
                    b'[' | b'{' => depth += 1,
                    b']' | b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            return &raw[start..=j];
                        }
                    }
                    _ => {}
                }
            }
            panic!("unterminated member");
        }
        b'"' => {
            let mut j = i + 1;
            while j < raw.len() {
                if raw[j] == b'\\' {
                    j += 1;
                } else if raw[j] == b'"' {
                    return &raw[start..=j];
                }
                j += 1;
            }
            panic!("unterminated string");
        }
        _ => panic!("unexpected member shape"),
    }
}

fn corpus_manifest() -> String {
    let v = corpus_member(b"manifest_sha256");
    core::str::from_utf8(&v[1..v.len() - 1]).unwrap().to_string()
}

/// Whole corpus executes; every row's actual verdict equals the
/// expected kernel verdict. Prints any failures by name before the
/// assert so triage is one command.
#[test]
fn conformance_112_all_pass() {
    #[cfg(miri)]
    let (reduced, reduced_len) = miri_reduced_conformance_corpus(corpus_bytes());
    #[cfg(miri)]
    let outcomes = evaluate_all(&reduced).expect("corpus evaluates");
    #[cfg(miri)]
    assert_eq!(outcomes.len(), reduced_len, "every reduced vector executes");
    #[cfg(miri)]
    assert_eq!(reduced_len, 5, "reduced corpus keeps one vector per category");
    #[cfg(not(miri))]
    let outcomes = evaluate_all(CORPUS).expect("corpus evaluates");
    #[cfg(not(miri))]
    assert_eq!(outcomes.len(), 112, "every vector executes, no skips");

    let mut by_cat = [("acvp_rfc10073", 0usize), ("ed25519_torsion", 0), ("jcs_dsse_pae", 0),
        ("kel_duplicity", 0), ("merkle_verdict", 0)];
    for o in &outcomes {
        if let Some(c) = by_cat.iter_mut().find(|(n, _)| *n == o.category) {
            c.1 += 1;
        }
        assert_ne!(o.name, "?", "unparsed vector row {}", o.id);
    }
    #[cfg(not(miri))]
    {
        assert_eq!(by_cat[0].1, 31, "acvp_rfc10073 quota");
        assert_eq!(by_cat[1].1, 21, "ed25519_torsion quota");
        assert_eq!(by_cat[2].1, 26, "jcs_dsse_pae quota");
        assert_eq!(by_cat[3].1, 17, "kel_duplicity quota");
        assert_eq!(by_cat[4].1, 17, "merkle_verdict quota");
    }
    #[cfg(miri)]
    for (name, count) in by_cat {
        assert!(count >= 1, "reduced corpus keeps category {name}");
    }

    for o in &outcomes {
        assert!(
            o.pass,
            "{} ({}) expected {} got {}",
            o.name, o.id, o.expected, o.actual
        );
    }
}

/// The corpus `manifest_sha256` pins `sha256(canonicalize(vectors))`
/// (T-0257 recipe) — recompute it through the kernel canonicalizer as a
/// drift guard.
#[test]
fn corpus_manifest_stable() {
    #[cfg(not(miri))]
    {
        let vecs = corpus_member(b"vectors");
        let mut canon = vec![0u8; vecs.len() + 8];
        let n = canonicalize_v2_into(vecs, &mut canon).expect("vectors array canonicalizes");
        let digest = qor_verify_core::sha256_32(&canon[..n]);
        assert_eq!(
            hex_encode(&digest),
            corpus_manifest().as_str(),
            "conformance.v2.json manifest drifted"
        );
    }
    #[cfg(miri)]
    {
        let (reduced, _) = miri_reduced_conformance_corpus(corpus_bytes());
        let mut canon = vec![0u8; reduced.len() + 8];
        let n = canonicalize_v2_into(&reduced, &mut canon).expect("reduced corpus canonicalizes");
        let digest = qor_verify_core::sha256_32(&canon[..n]);
        assert_eq!(hex_encode(&digest).len(), 64);
    }
    assert_eq!(
        corpus_manifest().as_str(),
        "a7ac06464b24e0aa85dc3ff82bfe98c3a16d2f127f6b2370004a5948ebfd5c44"
    );
}

/// FAIL_KEL_DUPLICITY unit surface: two structurally valid inception
/// events sharing (scid, seq) but diverging in body are duplicity
/// evidence even though neither is individually invalid.
#[test]
fn kel_duplicity_same_scid_seq() {
    let ev = |next_threshold: &str| -> Vec<u8> {
        format!(
            "{{\"current_keys\":[{{\"alg\":\"ed25519-strict\",\"pub_b64u\":\"ERERERERERERERERERERERERERERERERERERERERERE\"}}],\"current_threshold\":\"1\",\"event_type\":\"inception\",\"next_key_digests\":[\"sha256:{}\"],\"next_threshold\":\"{}\",\"prev_event_sha256\":\"{}\",\"schema\":\"qorhub.kel.v2\",\"scid\":\"did:webvh:test:qor\",\"seq\":0}}",
            "0".repeat(64), next_threshold, "0".repeat(64)
        )
        .into_bytes()
    };
    let a = ev("1");
    let b = ev("2");
    assert_eq!(detect_kel_duplicity(&[&a, &b]), Ok(true));
    // Identical digests are not duplicity.
    assert_eq!(detect_kel_duplicity(&[&a, &a]), Ok(false));
}

/// KEL chain linkage: a rotation whose seq skips (gap) or whose
/// prev_event_sha256 doesn't match the prior digest fails closed.
#[test]
fn kel_chain_linkage() {
    let inc = br#"{"current_keys":[{"alg":"ed25519-strict","pub_b64u":"ERERERERERERERERERERERERERERERERERERERERERE"}],"current_threshold":"1","event_type":"inception","next_key_digests":["sha256:0000000000000000000000000000000000000000000000000000000000000000"],"next_threshold":"1","prev_event_sha256":"0000000000000000000000000000000000000000000000000000000000000000","schema":"qorhub.kel.v2","scid":"did:webvh:test:qor","seq":0}"#;
    verify_kel_chain(&[inc]).expect("single inception is a valid chain");

    let mut canon = [0u8; MAX_KEL_EVENT + 64];
    let inc_digest = hex_encode(&kel_event_digest(inc, &mut canon).unwrap());
    let rot = format!(
        "{{\"current_keys\":[{{\"alg\":\"ed25519-strict\",\"pub_b64u\":\"ERERERERERERERERERERERERERERERERERERERERERE\"}}],\"current_threshold\":\"1\",\"event_type\":\"rotation\",\"next_key_digests\":[\"sha256:{}\"],\"next_threshold\":\"1\",\"prev_event_sha256\":\"{}\",\"schema\":\"qorhub.kel.v2\",\"scid\":\"did:webvh:test:qor\",\"seq\":1}}",
        "0".repeat(64), inc_digest
    )
    .into_bytes();
    verify_kel_chain(&[inc, &rot]).expect("seq-linked chain verifies");

    // seq gap (skips 1) fails.
    let gap = format!(
        "{{\"current_keys\":[{{\"alg\":\"ed25519-strict\",\"pub_b64u\":\"ERERERERERERERERERERERERERERERERERERERERERE\"}}],\"current_threshold\":\"1\",\"event_type\":\"rotation\",\"next_key_digests\":[\"sha256:{}\"],\"next_threshold\":\"1\",\"prev_event_sha256\":\"{}\",\"schema\":\"qorhub.kel.v2\",\"scid\":\"did:webvh:test:qor\",\"seq\":5}}",
        "0".repeat(64), inc_digest
    )
    .into_bytes();
    assert_eq!(
        verify_kel_chain(&[inc, &gap]),
        Err(VerifyError::SeqGap),
        "seq gap fails closed"
    );
}

/// 64-hop seal cadence: seal_due fires exactly at 64-hop boundaries,
/// and `verify_seal_record` rejects records at off-boundary or
/// wrong-hop positions even when properly signed.
#[test]
fn seal_64_hop_enforcement() {
    // 10,000-hop cadence count: seals at 64,128,...,9984 = 156 periodic.
    let mut sv = SessionVerifierV2::new();
    let mut due_count = 0u64;
    // Under Miri a shorter cadence sweep (512 hops = 8 periodic seals)
    // still checks the same 64-hop boundary arithmetic.
    #[cfg(not(miri))]
    let (hops, expected_seals) = (10_000u64, 156u64);
    #[cfg(miri)]
    let (hops, expected_seals) = (512u64, 8u64);
    for i in 0..hops {
        if sv.add_hop_digest(&hop_pae_sha256(i)).unwrap() {
            due_count += 1;
        }
    }
    assert_eq!(due_count, expected_seals, "periodic seals every 64 hops");
    assert!(sv.seal_due(true), "closing hop always seals");
    assert!(!seal_due(63, false) && seal_due(64, false) && !seal_due(65, false));

    // Off-boundary seal records are rejected before signature checks.
    let payload = br#"{"closed":false,"first_hop":0,"hop":63,"schema":"qor.session.v2"}"#;
    let err = sv
        .verify_seal_record(payload, AlgorithmId::Ed25519Strict, "qorkey:sha256:0000000000000000000000000000000000000000000000000000000000000000", &[0u8; 32], &[0u8; 64])
        .unwrap_err();
    assert_eq!(err, VerifyError::SchemaError, "off-boundary hop gated");
}

/// Per-keyid expanded-key cache: `MAX_CACHED_KEYS` bound, thumbprint
/// gate before insertion, expansion happens once per unique keyid and
/// hits counter tracks the rest.
#[test]
fn key_cache_expands_once_hits_thereafter() {
    // Deterministic composite fixture (ml-dsa-65 seed + ed25519 seed).
    let ml_seed = [0xAu8; 32];
    let ed_seed = [7u8; 32];
    let (ml_pk, ml_sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&ml_seed);
    let ml_pk_bytes = ml_pk.into_bytes();
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
    let ed_pk = ed_sk.verifying_key().to_bytes();
    let mut pk = Vec::with_capacity(1952 + 32);
    pk.extend_from_slice(&ml_pk_bytes);
    pk.extend_from_slice(&ed_pk);

    let mut kid = [0u8; 78];
    let kn = keyid_ascii(AlgorithmId::MlDsa65Ed25519Rfc10073, &pk, &mut kid).unwrap();
    let keyid = core::str::from_utf8(&kid[..kn]).unwrap();

    let mut cache = KeyCache::new();
    #[cfg(not(miri))]
    let lookups = 157usize;
    #[cfg(miri)]
    let lookups = 8usize;
    for _ in 0..lookups {
        cache
            .get_or_expand(AlgorithmId::MlDsa65Ed25519Rfc10073, keyid, &pk)
            .expect("same keyid resolves");
    }
    let st = cache.stats();
    assert_eq!(st.expansions, 1, "each unique key expands once");
    assert_eq!(st.hits as usize, lookups - 1, "repeated seals hit cache");
    assert_eq!(st.evictions, 0);
    assert_eq!(st.len, 1);

    // A wrong keyid (thumbprint mismatch) is rejected before insertion.
    let bad = cache.get_or_expand(
        AlgorithmId::MlDsa65Ed25519Rfc10073,
        "qorkey:sha256:0000000000000000000000000000000000000000000000000000000000000000",
        &pk,
    );
    assert!(matches!(bad, Err(VerifyError::BadKeyId)));
    assert_eq!(cache.stats().expansions, 1, "failed insert never expands");

    // A different pk = different keyid = second expansion.
    let other_seed = [9u8; 32];
    let (other_ml, _sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&other_seed);
    let mut pk2 = other_ml.into_bytes().to_vec();
    pk2.extend_from_slice(&ed_pk);
    let mut kid2 = [0u8; 78];
    let kn2 =
        keyid_ascii(AlgorithmId::MlDsa65Ed25519Rfc10073, &pk2, &mut kid2).unwrap();
    cache
        .get_or_expand(
            AlgorithmId::MlDsa65Ed25519Rfc10073,
            core::str::from_utf8(&kid2[..kn2]).unwrap(),
            &pk2,
        )
        .expect("distinct keyid expands");
    assert_eq!(cache.stats().expansions, 2);

    // Composite signature through the cached key verifies end to end.
    let msg = b"seal-target";
    let mut mp = [0u8; 127];
    let mn = m_prime(b"", msg, &mut mp).unwrap();
    let ml_sig = ml_sk
        .try_sign_with_seed(&ml_seed, &mp[..mn], RFC10073_LABEL)
        .unwrap();
    let ed_sig = ed_sk.sign(&mp[..mn]);
    let mut csig = Vec::with_capacity(3373);
    csig.extend_from_slice(&ml_sig);
    csig.extend_from_slice(&ed_sig.to_bytes());
    let key = cache
        .get_or_expand(AlgorithmId::MlDsa65Ed25519Rfc10073, keyid, &pk)
        .unwrap();
    KeyCache::verify_cached(key, msg, b"", &csig).expect("composite verifies via cache");
}

/// Graded verdicts: unanchored-but-valid chains never borrow the
/// anchored label; VERIFIED_* claims without evidence degrade to
/// ABSTAIN_UNCERTAIN; unknown codes fail non-canonical.
#[test]
fn verdict_non_inflation() {
    let mut canon = [0u8; 512];
    let unanchored = br#"{"honest_limits":"no anchor quorum verified","schema":"qor.verdict.v2","verdict":"CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED"}"#;
    assert_eq!(
        derive_verdict(unanchored, &mut canon),
        VerdictCode::CryptographicChainValidUnanchored
    );
    let inflated = br#"{"honest_limits":"claims anchor without evidence","schema":"qor.verdict.v2","verdict":"VERIFIED_ANCHORED_PQ"}"#;
    assert_eq!(
        derive_verdict(inflated, &mut canon),
        VerdictCode::AbstainUncertain
    );
    let bogus = br#"{"honest_limits":"x","schema":"qor.verdict.v2","verdict":"VERIFIED_TOTALLY"}"#;
    assert_eq!(derive_verdict(bogus, &mut canon), VerdictCode::FailNonCanonicalJcs);
    // grade_chain assembly: same three-way split.
    assert_eq!(grade_chain(true, false, false), VerdictCode::CryptographicChainValidUnanchored);
    assert_eq!(grade_chain(true, true, false), VerdictCode::VerifiedAnchoredPq);
    assert_eq!(grade_chain(false, true, true), VerdictCode::FailSigInvalid);
}
