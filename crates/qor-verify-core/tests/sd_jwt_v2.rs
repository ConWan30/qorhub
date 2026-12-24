//! T-0283 signed-fixture tests for RFC 9901 SD-JWT (Standard §6.2 Tier 1).
//!
//! The vector corpus carries opaque signature bytes of exact registered
//! length and is replayed structurally by the Python reference. Here,
//! signed equivalents of every corpus vector are rebuilt with real
//! ML-DSA-65 / composite signatures from fixed seeds and replayed with
//! exact outcome codes and processed claims (CODEX-ASTRA Round 1
//! BLOCK 3). Altered-signature and wrong-context cases are explicit
//! signed tests because the structural corpus cannot express them.

use ed25519_dalek::{Signer as _, SigningKey};
#[cfg(not(miri))]
use fips204::traits::{KeyGen, SerDes, Signer};
#[cfg(not(miri))]
use fips204::ml_dsa_65;
use qor_verify_core::jcs::{canonicalize, parse_strict, Value};
use qor_verify_core::pq::{m_prime, sha256_32, RFC10073_LABEL};
use qor_verify_core::sd_jwt_v2::{
    verify_sd_jwt_v2, KbExpectations, SdJwtError, SdJwtExpectations,
};
use qor_verify_core::AlgorithmId;

const ISSUER_SEED: [u8; 32] = [7u8; 32];
const HOLDER_SEED: [u8; 32] = [9u8; 32];
const NOW: i64 = 1_800_000_000;

fn b64url(raw: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let (chunks, rem) = raw.as_chunks::<3>();
    for c in chunks {
        let bits = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        for shift in [18, 12, 6, 0] {
            out.push(ALPHABET[((bits >> shift) & 63) as usize] as char);
        }
    }
    match rem.len() {
        1 => {
            let bits = u32::from(rem[0]) << 16;
            out.push(ALPHABET[((bits >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((bits >> 12) & 63) as usize] as char);
        }
        2 => {
            let bits = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(ALPHABET[((bits >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((bits >> 12) & 63) as usize] as char);
            out.push(ALPHABET[((bits >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

#[cfg(miri)]
fn hex_lower(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(H[(b >> 4) as usize] as char);
        out.push(H[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(miri)]
fn miri_fixture_pk(seed: &[u8; 32]) -> Vec<u8> {
    let sh = hex_lower(seed);
    let b64 = MIRI_SIGNED_FIXTURES
        .lines()
        .find_map(|line| {
            let mut parts = line.splitn(3, '\t');
            match (parts.next(), parts.next(), parts.next()) {
                (Some("PK"), Some(s), Some(pk)) if s == sh => Some(pk),
                _ => None,
            }
        })
        .unwrap_or_else(|| panic!("missing PK Miri fixture for seed {sh}"));
    b64url_decode(b64)
}

#[cfg(miri)]
fn miri_fixture_sig(seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let sh = hex_lower(seed);
    let mh = hex_lower(&sha256_32(msg));
    let ch = hex_lower(ctx);
    let b64 = MIRI_SIGNED_FIXTURES
        .lines()
        .find_map(|line| {
            let mut parts = line.splitn(5, '\t');
            match (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some("SIG"), Some(s), Some(m), Some(c), Some(sig))
                    if s == sh && m == mh && c == ch =>
                {
                    Some(sig)
                }
                _ => None,
            }
        })
        .unwrap_or_else(|| panic!("missing SIG Miri fixture for seed={sh} msg={mh} ctx={ch}"));
    b64url_decode(b64)
}

#[cfg(not(miri))]
fn cached_mldsa65(seed: &[u8; 32]) -> &'static (Vec<u8>, ml_dsa_65::PrivateKey) {
    static ISSUER: std::sync::OnceLock<(Vec<u8>, ml_dsa_65::PrivateKey)> = std::sync::OnceLock::new();
    static HOLDER: std::sync::OnceLock<(Vec<u8>, ml_dsa_65::PrivateKey)> = std::sync::OnceLock::new();
    static COMP: std::sync::OnceLock<(Vec<u8>, ml_dsa_65::PrivateKey)> = std::sync::OnceLock::new();
    let init = || {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        (pk.into_bytes().to_vec(), sk)
    };
    if *seed == ISSUER_SEED {
        ISSUER.get_or_init(init)
    } else if *seed == HOLDER_SEED {
        HOLDER.get_or_init(init)
    } else if *seed == [3u8; 32] {
        COMP.get_or_init(init)
    } else {
        Box::leak(Box::new(init()))
    }
}

fn sign_mldsa65(seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    #[cfg(miri)]
    {
        return (miri_fixture_pk(seed), miri_fixture_sig(seed, msg, ctx));
    }
    #[cfg(not(miri))]
    {
    type SigCacheKey = ([u8; 32], Vec<u8>, Vec<u8>);
    static SIG_CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeMap<SigCacheKey, Vec<u8>>>,
    > = std::sync::OnceLock::new();
    let (pk, sk) = cached_mldsa65(seed);
    let key = (*seed, msg.to_vec(), ctx.to_vec());
    if let Some(cached) = SIG_CACHE
        .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
        .lock()
        .expect("sig cache lock")
        .get(&key)
    {
        return (pk.clone(), cached.clone());
    }
    let sig = sk
        .try_sign_with_seed(seed, msg, ctx)
        .expect("ml-dsa-65 fixture sign")
        .to_vec();
    SIG_CACHE
        .get()
        .expect("sig cache init")
        .lock()
        .expect("sig cache lock")
        .insert(key, sig.clone());
    (pk.clone(), sig)
    }
}

fn issuer_pk() -> Vec<u8> {
    static PK: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    #[cfg(not(miri))]
    return PK.get_or_init(|| cached_mldsa65(&ISSUER_SEED).0.clone()).clone();
    #[cfg(miri)]
    PK.get_or_init(|| miri_fixture_pk(&ISSUER_SEED))
        .clone()
}

fn holder_pk() -> Vec<u8> {
    static PK: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    #[cfg(not(miri))]
    return PK.get_or_init(|| cached_mldsa65(&HOLDER_SEED).0.clone()).clone();
    #[cfg(miri)]
    PK.get_or_init(|| miri_fixture_pk(&HOLDER_SEED))
        .clone()
}

/// Sign `header.payload` with ML-DSA-65 under `seed`; returns compact JWS.
fn sign_jwt_mldsa65(header_json: &str, payload_json: &str, seed: &[u8; 32]) -> String {
    let signing_input = format!(
        "{}.{}",
        b64url(header_json.as_bytes()),
        b64url(payload_json.as_bytes())
    );
    let (_pk, sig) = sign_mldsa65(seed, signing_input.as_bytes(), b"");
    format!("{signing_input}.{}", b64url(&sig))
}

fn disclosure(salt: &str, name: Option<&str>, value_json: &str) -> String {
    let raw = match name {
        Some(name) => format!("[\"{salt}\",\"{name}\",{value_json}]"),
        None => format!("[\"{salt}\",{value_json}]"),
    };
    b64url(raw.as_bytes())
}

fn digest(disclosure_segment: &str) -> String {
    b64url(&sha256_32(disclosure_segment.as_bytes()))
}

fn expectations<'a>(pk: &'a [u8]) -> SdJwtExpectations<'a> {
    SdJwtExpectations {
        issuer_alg: AlgorithmId::MlDsa65,
        issuer_pk: pk,
        kb: None,
    }
}

fn kb_expectations<'a>(issuer_pk: &'a [u8], holder_pk: &'a [u8]) -> SdJwtExpectations<'a> {
    SdJwtExpectations {
        issuer_alg: AlgorithmId::MlDsa65,
        issuer_pk,
        kb: Some(KbExpectations {
            holder_alg: AlgorithmId::MlDsa65,
            holder_pk,
            holder_kid: "holder-1",
            aud: "https://verifier.example",
            nonce: "nonce-abc-123",
            now: NOW,
            max_age_secs: 300,
        }),
    }
}

const HEADER: &str = "{\"alg\":\"ML-DSA-65\",\"typ\":\"sd+jwt\"}";

#[test]
fn basic_disclosure_passes_and_hidden_claim_stays_hidden() {
    let pk = issuer_pk();
    let d1 = disclosure("salt-alpha-0000001", Some("tests_passed"), "true");
    let hidden = disclosure("salt-hidden-000003", Some("argv"), "[\"--secret\"]");
    let payload = format!(
        "{{\"iss\":\"https://issuer.example\",\"_sd_alg\":\"sha-256\",\"_sd\":[\"{}\",\"{}\"]}}",
        digest(&d1),
        digest(&hidden)
    );
    let presentation = format!("{}~{d1}~", sign_jwt_mldsa65(HEADER, &payload, &ISSUER_SEED));
    let outcome = verify_sd_jwt_v2(&presentation, &expectations(&pk))
        .expect("basic presentation checks");
    assert_eq!(outcome.code(), "SDJWT_DISCLOSED_CLAIMS_CHECKED");
    assert_eq!(outcome.disclosed, 1);
    assert!(!outcome.kb_checked);
    assert_eq!(
        outcome.claims.get("tests_passed"),
        Some(&Value::Bool(true))
    );
    assert_eq!(outcome.claims.get("argv"), None);
    assert_eq!(outcome.claims.get("_sd"), None);
}

#[test]
fn nested_and_array_disclosures_process() {
    let pk = issuer_pk();
    let city = disclosure("salt-nested-000004", Some("city"), "\"Bastrop\"");
    let tag = disclosure("salt-array-0000005", None, "\"alpha\"");
    let payload = format!(
        "{{\"address\":{{\"country\":\"US\",\"_sd\":[\"{}\"]}},\"tags\":[{{\"...\":\"{}\"}},\"plain\"]}}",
        digest(&city),
        digest(&tag)
    );
    let presentation = format!(
        "{}~{city}~{tag}~",
        sign_jwt_mldsa65(HEADER, &payload, &ISSUER_SEED)
    );
    let outcome = verify_sd_jwt_v2(&presentation, &expectations(&pk))
        .expect("nested presentation checks");
    assert_eq!(outcome.disclosed, 2);
    let address = outcome.claims.get("address").expect("address present");
    assert_eq!(
        address.get("city").and_then(Value::as_str),
        Some("Bastrop")
    );
    let tags = outcome
        .claims
        .get("tags")
        .and_then(Value::as_array)
        .expect("tags present");
    assert_eq!(tags.len(), 2);
    assert_eq!(tags[0].as_str(), Some("alpha"));
}

#[test]
fn composite_alg_passes() {
    let ml_seed = [3u8; 32];
    let ed_seed = [4u8; 32];
    let d1 = disclosure("salt-comp-00000007", Some("tests_passed"), "true");
    let payload = format!("{{\"_sd\":[\"{}\"]}}", digest(&d1));
    let signing_input = format!(
        "{}.{}",
        b64url(b"{\"alg\":\"ML-DSA-65-Ed25519\",\"typ\":\"sd+jwt\"}"),
        b64url(payload.as_bytes())
    );
    let mut mp = [0u8; 127];
    let n = m_prime(b"", signing_input.as_bytes(), &mut mp).expect("m_prime");
    let (ml_pk, ml_sig) = sign_mldsa65(&ml_seed, &mp[..n], RFC10073_LABEL);
    let ed_sk = SigningKey::from_bytes(&ed_seed);
    let mut pk = ml_pk;
    pk.extend_from_slice(&ed_sk.verifying_key().to_bytes());
    let mut sig = ml_sig;
    sig.extend_from_slice(&ed_sk.sign(&mp[..n]).to_bytes());
    let presentation = format!("{signing_input}.{}~{d1}~", b64url(&sig));
    let outcome = verify_sd_jwt_v2(
        &presentation,
        &SdJwtExpectations {
            issuer_alg: AlgorithmId::MlDsa65Ed25519Rfc10073,
            issuer_pk: &pk,
            kb: None,
        },
    )
    .expect("composite presentation checks");
    assert_eq!(outcome.disclosed, 1);
}

#[test]
fn alg_none_and_downgrade_reject() {
    let pk = issuer_pk();
    for header in [
        "{\"alg\":\"none\",\"typ\":\"sd+jwt\"}",
        "{\"alg\":\"EdDSA\",\"typ\":\"sd+jwt\"}",
        "{\"alg\":\"ML-DSA-44\",\"typ\":\"sd+jwt\"}",
    ] {
        let presentation = format!(
            "{}~",
            sign_jwt_mldsa65(header, "{\"sub\":\"x\"}", &ISSUER_SEED)
        );
        assert_eq!(
            verify_sd_jwt_v2(&presentation, &expectations(&pk)),
            Err(SdJwtError::AlgRejected),
            "header {header}"
        );
    }
}

#[test]
fn altered_signature_rejects() {
    let pk = issuer_pk();
    let jwt = sign_jwt_mldsa65(HEADER, "{\"sub\":\"x\"}", &ISSUER_SEED);
    let mut bytes = jwt.into_bytes();
    // Flip one signature-segment character to another alphabet character.
    let pos = bytes.len() - 5;
    bytes[pos] = if bytes[pos] == b'A' { b'B' } else { b'A' };
    let presentation = format!("{}~", String::from_utf8(bytes).expect("ascii"));
    assert_eq!(
        verify_sd_jwt_v2(&presentation, &expectations(&pk)),
        Err(SdJwtError::BadSignature)
    );
}

#[test]
fn altered_disclosure_and_duplicate_digest_reject() {
    let pk = issuer_pk();
    let d1 = disclosure("salt-alpha-0000001", Some("tests_passed"), "true");
    let altered = disclosure("salt-alpha-0000001", Some("tests_passed"), "false");
    let payload = format!("{{\"_sd\":[\"{}\"]}}", digest(&d1));
    let jwt = sign_jwt_mldsa65(HEADER, &payload, &ISSUER_SEED);
    assert_eq!(
        verify_sd_jwt_v2(&format!("{jwt}~{altered}~"), &expectations(&pk)),
        Err(SdJwtError::UnreferencedDisclosure)
    );
    assert_eq!(
        verify_sd_jwt_v2(&format!("{jwt}~{d1}~{d1}~"), &expectations(&pk)),
        Err(SdJwtError::DuplicateDigest)
    );
    let dup_payload = format!(
        "{{\"_sd\":[\"{0}\",\"{0}\"]}}",
        digest(&d1)
    );
    let dup_jwt = sign_jwt_mldsa65(HEADER, &dup_payload, &ISSUER_SEED);
    assert_eq!(
        verify_sd_jwt_v2(&format!("{dup_jwt}~{d1}~"), &expectations(&pk)),
        Err(SdJwtError::DuplicateDigest)
    );
}

#[test]
fn claim_collision_rejects() {
    let pk = issuer_pk();
    let d1 = disclosure("salt-alpha-0000001", Some("tests_passed"), "true");
    let payload = format!(
        "{{\"tests_passed\":false,\"_sd\":[\"{}\"]}}",
        digest(&d1)
    );
    let presentation = format!(
        "{}~{d1}~",
        sign_jwt_mldsa65(HEADER, &payload, &ISSUER_SEED)
    );
    assert_eq!(
        verify_sd_jwt_v2(&presentation, &expectations(&pk)),
        Err(SdJwtError::ClaimCollision)
    );
}

fn kb_presentation(sd_hash_override: Option<String>) -> String {
    kb_presentation_full("{\"kid\":\"holder-1\"}", "{\"alg\":\"ML-DSA-65\",\"typ\":\"kb+jwt\"}", sd_hash_override)
}

fn kb_presentation_full(
    cnf_json: &str,
    kb_header: &str,
    sd_hash_override: Option<String>,
) -> String {
    let d1 = disclosure("salt-kb-0000000010", Some("tests_passed"), "true");
    let payload = format!(
        "{{\"cnf\":{cnf_json},\"_sd\":[\"{}\"]}}",
        digest(&d1)
    );
    let prefix = format!(
        "{}~{d1}~",
        sign_jwt_mldsa65(HEADER, &payload, &ISSUER_SEED)
    );
    let sd_hash = sd_hash_override
        .unwrap_or_else(|| b64url(&sha256_32(prefix.as_bytes())));
    let kb_payload = format!(
        "{{\"aud\":\"https://verifier.example\",\"nonce\":\"nonce-abc-123\",\"iat\":{},\"sd_hash\":\"{sd_hash}\"}}",
        NOW - 10
    );
    let kb = sign_jwt_mldsa65(kb_header, &kb_payload, &HOLDER_SEED);
    format!("{prefix}{kb}")
}

#[test]
fn key_binding_passes_and_sd_hash_mismatch_rejects() {
    let ipk = issuer_pk();
    let hpk = holder_pk();
    let outcome = verify_sd_jwt_v2(
        &kb_presentation(None),
        &kb_expectations(&ipk, &hpk),
    )
    .expect("key-bound presentation checks");
    assert!(outcome.kb_checked);
    assert_eq!(outcome.disclosed, 1);

    let wrong = b64url(&[0u8; 32]);
    assert_eq!(
        verify_sd_jwt_v2(
            &kb_presentation(Some(wrong)),
            &kb_expectations(&ipk, &hpk)
        ),
        Err(SdJwtError::KbSdHashMismatch)
    );
}

#[test]
fn key_binding_presence_must_match_expectations() {
    let ipk = issuer_pk();
    let hpk = holder_pk();
    let with_kb = kb_presentation(None);
    assert_eq!(
        verify_sd_jwt_v2(&with_kb, &expectations(&ipk)),
        Err(SdJwtError::KbUnexpected)
    );
    let without_kb = format!(
        "{}~",
        sign_jwt_mldsa65(HEADER, "{\"cnf\":{\"kid\":\"holder-1\"}}", &ISSUER_SEED)
    );
    assert_eq!(
        verify_sd_jwt_v2(&without_kb, &kb_expectations(&ipk, &hpk)),
        Err(SdJwtError::KbMissing)
    );
}

#[test]
fn malformed_structure_rejects() {
    let pk = issuer_pk();
    let jwt = sign_jwt_mldsa65(HEADER, "{\"sub\":\"x\"}", &ISSUER_SEED);
    assert_eq!(
        verify_sd_jwt_v2(&format!("{jwt}~~"), &expectations(&pk)),
        Err(SdJwtError::MalformedPresentation)
    );
    assert_eq!(
        verify_sd_jwt_v2("", &expectations(&pk)),
        Err(SdJwtError::MalformedPresentation)
    );
}

#[test]
fn kb_typ_missing_rejects() {
    // CODEX-ASTRA Round 1 BLOCK 2: a signed KB-JWT without typ must not
    // return kb_checked=true.
    let ipk = issuer_pk();
    let hpk = holder_pk();
    let presentation = kb_presentation_full(
        "{\"kid\":\"holder-1\"}",
        "{\"alg\":\"ML-DSA-65\"}",
        None,
    );
    assert_eq!(
        verify_sd_jwt_v2(&presentation, &kb_expectations(&ipk, &hpk)),
        Err(SdJwtError::TypRejected)
    );
}

#[test]
fn cnf_null_malformed_and_mismatched_reject() {
    // CODEX-ASTRA Round 1 BLOCK 2: null cnf returned kb_checked=true.
    let ipk = issuer_pk();
    let hpk = holder_pk();
    #[cfg(not(miri))]
    let cases = [
        ("null", SdJwtError::CnfInvalid),
        ("\"holder-1\"", SdJwtError::CnfInvalid),
        ("{}", SdJwtError::CnfInvalid),
        ("{\"kid\":7}", SdJwtError::CnfInvalid),
        ("{\"kid\":\"\"}", SdJwtError::CnfInvalid),
        ("{\"kid\":\"holder-1\",\"jwk\":{}}", SdJwtError::CnfInvalid),
        ("{\"kid\":\"holder-2\"}", SdJwtError::CnfMismatch),
    ];
    #[cfg(miri)]
    let cases = [
        ("null", SdJwtError::CnfInvalid),
        ("{\"kid\":\"holder-2\"}", SdJwtError::CnfMismatch),
    ];
    for (cnf, expected) in cases {
        let presentation = kb_presentation_full(
            cnf,
            "{\"alg\":\"ML-DSA-65\",\"typ\":\"kb+jwt\"}",
            None,
        );
        assert_eq!(
            verify_sd_jwt_v2(&presentation, &kb_expectations(&ipk, &hpk)),
            Err(expected),
            "cnf {cnf}"
        );
    }
}

#[test]
fn wrong_context_signature_rejects() {
    // SD-JWT JWS signatures are checked with an empty context; a
    // signature made under any other context must fail closed.
    let pk = issuer_pk();
    let signing_input = format!(
        "{}.{}",
        b64url(HEADER.as_bytes()),
        b64url(b"{\"sub\":\"x\"}")
    );
    let (_pk, sig) = sign_mldsa65(&ISSUER_SEED, signing_input.as_bytes(), b"qor.wrong-context");
    let presentation = format!("{signing_input}.{}~", b64url(&sig));
    assert_eq!(
        verify_sd_jwt_v2(&presentation, &expectations(&pk)),
        Err(SdJwtError::BadSignature)
    );
}

// --- Signed corpus replay (BLOCK 3) ---

#[cfg(not(miri))]
const CORPUS: &str =
    include_str!("../../../docs/specs/v2/vectors/sd_jwt_v1_vectors.json");
#[cfg(miri)]
const CORPUS: &str =
    include_str!("fixtures/sd_jwt_v2_miri_vectors.json");

fn b64url_decode(segment: &str) -> Vec<u8> {
    fn value(byte: u8) -> u8 {
        match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("corpus segment is not base64url"),
        }
    }
    let bytes = segment.as_bytes();
    let mut out = Vec::new();
    let (chunks, rem) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let bits = (u32::from(value(chunk[0])) << 18)
            | (u32::from(value(chunk[1])) << 12)
            | (u32::from(value(chunk[2])) << 6)
            | u32::from(value(chunk[3]));
        out.extend_from_slice(&bits.to_be_bytes()[1..]);
    }
    match rem.len() {
        0 => {}
        2 => {
            let bits = (u32::from(value(rem[0])) << 18) | (u32::from(value(rem[1])) << 12);
            out.push(bits.to_be_bytes()[1]);
        }
        3 => {
            let bits = (u32::from(value(rem[0])) << 18)
                | (u32::from(value(rem[1])) << 12)
                | (u32::from(value(rem[2])) << 6);
            out.extend_from_slice(&bits.to_be_bytes()[1..3]);
        }
        _ => panic!("corpus segment has invalid base64url length"),
    }
    out
}

fn composite_pk() -> Vec<u8> {
    static PK: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    PK.get_or_init(|| {
        #[cfg(not(miri))]
        let ml_pk = cached_mldsa65(&[3u8; 32]).0.clone();
        #[cfg(miri)]
        let ml_pk = miri_fixture_pk(&[3u8; 32]);
        let ed_sk = SigningKey::from_bytes(&[4u8; 32]);
        let mut pk = ml_pk;
        pk.extend_from_slice(&ed_sk.verifying_key().to_bytes());
        pk
    })
    .clone()
}

fn issuer_pk_for_alg(alg_id: i64) -> Vec<u8> {
    match alg_id {
        0x0102 => issuer_pk(),
        0x0201 => composite_pk(),
        other => panic!("corpus issuer_alg_id {other} not in SD-JWT profile"),
    }
}

/// Sign `signing_input` under the corpus issuer key for `alg_id`. With
/// `wrong_message`, sign different bytes so verification fails with the
/// corpus rejection code (signed equivalent of a wrong-length or
/// altered signature segment).
#[cfg(not(miri))]
fn sign_issuer(alg_id: i64, signing_input: &str, wrong_message: bool) -> String {
    let message = if wrong_message {
        format!("{signing_input}.wrong")
    } else {
        signing_input.to_string()
    };
    let sig = match alg_id {
        0x0102 => sign_mldsa65(&ISSUER_SEED, message.as_bytes(), b"").1,
        0x0201 => {
            let mut mp = [0u8; 127];
            let n = m_prime(b"", message.as_bytes(), &mut mp).expect("m_prime");
            let (_pk, ml_sig) = sign_mldsa65(&[3u8; 32], &mp[..n], RFC10073_LABEL);
            let ed_sk = SigningKey::from_bytes(&[4u8; 32]);
            let mut sig = ml_sig;
            sig.extend_from_slice(&ed_sk.sign(&mp[..n]).to_bytes());
            sig
        }
        other => panic!("corpus issuer_alg_id {other} not in SD-JWT profile"),
    };
    format!("{signing_input}.{}", b64url(&sig))
}

#[cfg(not(miri))]
fn resign_issuer(segment: &str, alg_id: i64, expect: &str) -> String {
    let parts: Vec<&str> = segment.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return segment.to_string();
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    sign_issuer(alg_id, &signing_input, expect == "SDJWT_BAD_SIGNATURE")
}

#[cfg(not(miri))]
fn resign_kb(segment: &str, prefix: &str, expect: &str) -> String {
    let parts: Vec<&str> = segment.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return segment.to_string();
    }
    // Re-signing the issuer changed the prefix, so sd_hash is recomputed
    // over the signed prefix — except for the mismatch vector, whose
    // payload is kept byte-for-byte so it stays mismatched.
    let payload_b64 = if expect == "SDJWT_KB_SD_HASH_MISMATCH" {
        parts[1].to_string()
    } else {
        let payload = parse_strict(&b64url_decode(parts[1])).expect("corpus KB payload");
        let Value::Object(rows) = payload else {
            panic!("corpus KB payload is not an object");
        };
        let sd_hash = b64url(&sha256_32(prefix.as_bytes()));
        let rows: Vec<(String, Value)> = rows
            .into_iter()
            .map(|(key, value)| {
                if key == "sd_hash" {
                    (key, Value::String(sd_hash.clone()))
                } else {
                    (key, value)
                }
            })
            .collect();
        b64url(&canonicalize(&Value::Object(rows)))
    };
    let signing_input = format!("{}.{payload_b64}", parts[0]);
    let message = if expect == "SDJWT_KB_BAD_SIGNATURE" {
        format!("{signing_input}.wrong")
    } else {
        signing_input.clone()
    };
    let (_pk, sig) = sign_mldsa65(&HOLDER_SEED, message.as_bytes(), b"");
    format!("{signing_input}.{}", b64url(&sig))
}

/// Pre-signed presentations generated by the native signing helpers,
/// used only under Miri so the interpreter verifies signatures without
/// paying for ML-DSA key generation and signing. Format per line:
/// "VEC\t<vector name>\t<presentation>" or
/// "CHAIN\t<links>\t<array_links>\t<presentation>".
#[cfg(miri)]
const MIRI_SIGNED_FIXTURES: &str =
    include_str!("fixtures/sd_jwt_v2_miri_signed.tsv");

#[cfg(miri)]
fn miri_fixture_vector(name: &str) -> Option<String> {
    MIRI_SIGNED_FIXTURES.lines().find_map(|line| {
        let mut parts = line.splitn(3, '\t');
        match (parts.next(), parts.next(), parts.next()) {
            (Some("VEC"), Some(n), Some(p)) if n == name => Some(p.to_string()),
            _ => None,
        }
    })
}

#[cfg(miri)]
fn miri_fixture_chain(links: usize, array_links: bool) -> Option<String> {
    let links_s = links.to_string();
    let array_s = if array_links { "true" } else { "false" };
    MIRI_SIGNED_FIXTURES.lines().find_map(|line| {
        let mut parts = line.splitn(4, '\t');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("CHAIN"), Some(l), Some(a), Some(p)) if l == links_s && a == array_s => {
                Some(p.to_string())
            }
            _ => None,
        }
    })
}

#[cfg(miri)]
fn miri_corpus_vector_selected(vectors: &[Value], index: usize) -> bool {
    // Under Miri, verify 4 representative pre-signed vectors covering
    // ML-DSA-65 PASS, composite PASS, bad-sig rejection, and KB mismatch.
    let name = vectors[index].get("name").and_then(Value::as_str).unwrap_or("");
    matches!(
        name,
        "basic_two_disclosed_hidden_and_decoy"
            | "sig_wrong_length"
            | "kb_sd_hash_mismatch"
    )
}

fn signed_equivalent(vector: &Value) -> String {
    #[cfg(miri)]
    {
        let name = vector.get("name").and_then(Value::as_str).expect("name");
        return miri_fixture_vector(name)
            .unwrap_or_else(|| panic!("missing VEC Miri fixture for {name}"));
    }
    #[cfg(not(miri))]
    {
    let presentation = vector
        .get("presentation")
        .and_then(Value::as_str)
        .expect("corpus presentation");
    let expect = vector
        .get("expect")
        .and_then(Value::as_str)
        .expect("corpus expect");
    let alg_id = vector
        .get("issuer_alg_id")
        .and_then(Value::as_int)
        .expect("corpus issuer_alg_id");
    let mut segments: Vec<String> =
        presentation.split('~').map(str::to_string).collect();
    segments[0] = resign_issuer(&segments[0], alg_id, expect);
    let has_kb = segments.len() > 1
        && segments.last().is_some_and(|last| last.contains('.'));
    if has_kb {
        let kb_index = segments.len() - 1;
        let prefix = format!("{}~", segments[..kb_index].join("~"));
        segments[kb_index] = resign_kb(&segments[kb_index], &prefix, expect);
    }
    segments.join("~")
    }
}

#[test]
fn corpus_signed_replay_all_vectors() {
    let corpus = parse_strict(CORPUS.as_bytes()).expect("corpus parses");
    let vectors = corpus
        .get("vectors")
        .and_then(Value::as_array)
        .expect("corpus vectors");
    assert_eq!(
        corpus.get("count").and_then(Value::as_int),
        Some(i64::try_from(vectors.len()).expect("count fits"))
    );
    let hpk = holder_pk();
    for (index, vector) in vectors.iter().enumerate() {
        #[cfg(not(miri))]
        let _ = index;
        #[cfg(miri)]
        if !miri_corpus_vector_selected(vectors, index) {
            continue;
        }
        let name = vector.get("name").and_then(Value::as_str).expect("name");
        let expect = vector.get("expect").and_then(Value::as_str).expect("expect");
        let alg_id = vector
            .get("issuer_alg_id")
            .and_then(Value::as_int)
            .expect("issuer_alg_id");
        let ipk = issuer_pk_for_alg(alg_id);
        let issuer_alg = AlgorithmId::from_u16(
            u16::try_from(alg_id).expect("alg id fits"),
        )
        .expect("alg id registered");
        let presentation = signed_equivalent(vector);
        let kb_owned = match vector.get("kb") {
            Some(Value::Object(_)) => {
                let kb = vector.get("kb").expect("kb object");
                Some((
                    kb.get("holder_kid")
                        .and_then(Value::as_str)
                        .expect("holder_kid")
                        .to_string(),
                    kb.get("aud")
                        .and_then(Value::as_str)
                        .expect("aud")
                        .to_string(),
                    kb.get("nonce")
                        .and_then(Value::as_str)
                        .expect("nonce")
                        .to_string(),
                    kb.get("now").and_then(Value::as_int).expect("now"),
                    kb.get("max_age_secs")
                        .and_then(Value::as_int)
                        .expect("max_age_secs"),
                ))
            }
            _ => None,
        };
        let expectations = SdJwtExpectations {
            issuer_alg,
            issuer_pk: &ipk,
            kb: kb_owned.as_ref().map(|(kid, aud, nonce, now, max_age)| {
                KbExpectations {
                    holder_alg: AlgorithmId::MlDsa65,
                    holder_pk: &hpk,
                    holder_kid: kid,
                    aud,
                    nonce,
                    now: *now,
                    max_age_secs: *max_age,
                }
            }),
        };
        match verify_sd_jwt_v2(&presentation, &expectations) {
            Ok(outcome) => {
                assert_eq!(expect, "PASS", "vector {name}");
                assert_eq!(outcome.kb_checked, kb_owned.is_some(), "vector {name}");
                if let Some(expected_claims) = vector.get("expect_claims") {
                    assert_eq!(
                        canonicalize(&outcome.claims),
                        canonicalize(expected_claims),
                        "vector {name} claims"
                    );
                }
            }
            Err(err) => {
                assert_eq!(err.code(), expect, "vector {name}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// T-0295: bounded cross-disclosure recursion depth
// ---------------------------------------------------------------------------

/// Build a signed presentation whose disclosures form a chain of
/// `links` object-property disclosures: the issuer payload references
/// d0, and each di's value is `{"_sd": [digest(d{i+1})]}`; the last
/// disclosed value is `true`. Returns the presentation and disclosure
/// count. `array_links` switches the linking shape to array elements
/// `{"...": digest}`.
fn chained_presentation(links: usize, array_links: bool) -> String {
    assert!(links >= 1);
    #[cfg(miri)]
    if let Some(signed) = miri_fixture_chain(links, array_links) {
        return signed;
    }
    let mut segments: Vec<String> = Vec::with_capacity(links);
    let mut next_digest: Option<String> = None;
    for i in (0..links).rev() {
        let value = match &next_digest {
            None => "true".to_string(),
            Some(d) if array_links => format!("[{{\"...\":\"{d}\"}}]"),
            Some(d) => format!("{{\"_sd\":[\"{d}\"]}}"),
        };
        // Every link of an array chain is referenced as an array
        // element, so every array-chain disclosure is unnamed.
        let seg = if array_links {
            disclosure(&format!("salt-chain-{i:08}"), None, &value)
        } else {
            disclosure(&format!("salt-chain-{i:08}"), Some("n"), &value)
        };
        next_digest = Some(digest(&seg));
        segments.push(seg);
    }
    segments.reverse();
    let first = next_digest.expect("at least one link");
    let payload = if array_links {
        format!("{{\"chain\":[{{\"...\":\"{first}\"}}]}}")
    } else {
        format!("{{\"_sd\":[\"{first}\"]}}")
    };
    let jwt = sign_jwt_mldsa65(HEADER, &payload, &ISSUER_SEED);
    let mut presentation = jwt;
    for seg in &segments {
        presentation.push('~');
        presentation.push_str(seg);
    }
    presentation.push('~');
    presentation
}

#[test]
fn cross_disclosure_chain_depth_bound_is_exact_t0295() {
    use qor_verify_core::sd_jwt_v2::{MAX_SD_JWT_DISCLOSURES, MAX_SD_JWT_DISCLOSURE_DEPTH};
    assert_eq!(MAX_SD_JWT_DISCLOSURE_DEPTH, 64);
    let pk = issuer_pk();
    // Object-property chain: payload `_sd` -> d0 (depth 1) -> ... so a
    // chain of `links` disclosures reaches depth `links`.
    #[cfg(not(miri))]
    let pass_links = [1usize, 8, MAX_SD_JWT_DISCLOSURE_DEPTH];
    #[cfg(miri)]
    let pass_links = [MAX_SD_JWT_DISCLOSURE_DEPTH];
    for links in pass_links {
        let outcome = verify_sd_jwt_v2(&chained_presentation(links, false), &expectations(&pk))
            .unwrap_or_else(|e| panic!("chain of {links} links must pass, got {e:?}"));
        assert_eq!(outcome.disclosed, links);
    }
    #[cfg(not(miri))]
    let fail_links = [MAX_SD_JWT_DISCLOSURE_DEPTH + 1, 128, MAX_SD_JWT_DISCLOSURES];
    #[cfg(miri)]
    let fail_links = [MAX_SD_JWT_DISCLOSURE_DEPTH + 1];
    for links in fail_links {
        assert_eq!(
            verify_sd_jwt_v2(&chained_presentation(links, false), &expectations(&pk))
                .map(|o| o.disclosed),
            Err(SdJwtError::DisclosureInvalid),
            "object chain of {links} links"
        );
    }
    // One disclosure beyond the cap is malformed presentation, not depth.
    assert_eq!(
        verify_sd_jwt_v2(
            &chained_presentation(MAX_SD_JWT_DISCLOSURES + 1, false),
            &expectations(&pk)
        )
        .map(|o| o.disclosed),
        Err(SdJwtError::MalformedPresentation)
    );
}

#[test]
fn cross_disclosure_array_chain_depth_bound_is_exact_t0295() {
    #[cfg(not(miri))]
    use qor_verify_core::sd_jwt_v2::MAX_SD_JWT_DISCLOSURES;
    use qor_verify_core::sd_jwt_v2::MAX_SD_JWT_DISCLOSURE_DEPTH;
    let pk = issuer_pk();
    // Array links: payload root (0) -> `chain` array (1) -> disclosed
    // array value (2), then one more level per further link, so the
    // deepest passing array chain holds
    // MAX_SD_JWT_DISCLOSURE_DEPTH - 1 links.
    let deepest = MAX_SD_JWT_DISCLOSURE_DEPTH - 1;
    assert_eq!(deepest, 63);
    let outcome = verify_sd_jwt_v2(
        &chained_presentation(deepest, true),
        &expectations(&pk),
    )
    .expect("array chain at the depth bound passes");
    assert_eq!(outcome.disclosed, deepest);
    #[cfg(not(miri))]
    let fail_links = [deepest + 1, MAX_SD_JWT_DISCLOSURE_DEPTH, MAX_SD_JWT_DISCLOSURES];
    #[cfg(miri)]
    let fail_links = [deepest + 1];
    for links in fail_links {
        assert_eq!(
            verify_sd_jwt_v2(&chained_presentation(links, true), &expectations(&pk))
                .map(|o| o.disclosed),
            Err(SdJwtError::DisclosureInvalid),
            "array chain of {links} links"
        );
    }
}
