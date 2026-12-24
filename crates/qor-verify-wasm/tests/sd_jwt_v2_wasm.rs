//! T-0283 wasm projection tests for RFC 9901 SD-JWT.
//!
//! The projection must add zero predicate logic: these tests pin argument
//! marshaling and exact kernel outcome codes. Signed equivalents of
//! every `sd_jwt_v1_vectors.json` corpus vector are rebuilt with real
//! ML-DSA-65 / composite signatures from fixed seeds and replayed
//! through the projection with exact outcome codes and processed claims
//! (CODEX-ASTRA Round 1 BLOCK 3), mirroring the kernel replay in
//! `crates/qor-verify-core/tests/sd_jwt_v2.rs`.

use ed25519_dalek::{Signer as _, SigningKey};
use fips204::traits::{KeyGen, SerDes, Signer};
use fips204::ml_dsa_65;
use qor_verify_core::jcs::{canonicalize, parse_strict, Value};
use qor_verify_core::pq::{m_prime, sha256_32, RFC10073_LABEL};
use qor_verify_wasm::verify_sd_jwt_v2;

const ISSUER_SEED: [u8; 32] = [7u8; 32];
const HOLDER_SEED: [u8; 32] = [9u8; 32];

fn parse_out(text: &str) -> Value {
    parse_strict(text.as_bytes()).expect("wrapper output must be strict JSON")
}

fn code_of(text: &str) -> String {
    let value = parse_out(text);
    assert_eq!(value.get("ok"), Some(&Value::Bool(false)));
    value
        .get("code")
        .and_then(Value::as_str)
        .expect("error object carries code")
        .to_string()
}

fn pk_hex(len: usize) -> String {
    "ab".repeat(len)
}

#[test]
fn alg_none_rejects_with_kernel_code() {
    // header {"alg":"none","typ":"sd+jwt"}, payload {"sub":"x"}, sig "AAAA"
    let presentation = "eyJhbGciOiJub25lIiwidHlwIjoic2Qrand0In0.eyJzdWIiOiJ4In0.AAAA~";
    let out = verify_sd_jwt_v2(presentation, 0x0102, &pk_hex(1952), "");
    assert_eq!(code_of(&out), "SDJWT_ALG_REJECTED");
}

#[test]
fn malformed_presentation_rejects_with_kernel_code() {
    let out = verify_sd_jwt_v2("", 0x0102, &pk_hex(1952), "");
    assert_eq!(code_of(&out), "SDJWT_MALFORMED_PRESENTATION");
}

#[test]
fn unknown_alg_id_and_short_pk_fail_closed() {
    let out = verify_sd_jwt_v2("a.b.c~", 0x9999, &pk_hex(1952), "");
    assert_eq!(code_of(&out), "BAD_KEY_ID");
    let out = verify_sd_jwt_v2("a.b.c~", 0x0102, &pk_hex(32), "");
    assert_eq!(code_of(&out), "BAD_KEY_ID");
}

#[test]
fn kb_expectations_without_kb_jwt_reject() {
    // Well-formed issuer segment shape is not required: key-binding
    // presence is decided before issuer parsing, so a presentation with
    // no KB segment plus expectations must give SDJWT_KB_MISSING.
    let kb_json = format!(
        "{{\"holder_alg_id\":258,\"holder_pk_hex\":\"{}\",\"holder_kid\":\"holder-1\",\"aud\":\"https://verifier.example\",\"nonce\":\"n\",\"now\":1800000000,\"max_age_secs\":300}}",
        pk_hex(1952)
    );
    let out = verify_sd_jwt_v2("a.b.c~", 0x0102, &pk_hex(1952), &kb_json);
    assert_eq!(code_of(&out), "SDJWT_KB_MISSING");
}

// --- Signed corpus replay (BLOCK 3) ---

const CORPUS: &str =
    include_str!("../../../docs/specs/v2/vectors/sd_jwt_v1_vectors.json");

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

fn sign_mldsa65(seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
    let sig = sk
        .try_sign_with_seed(seed, msg, ctx)
        .expect("ml-dsa-65 fixture sign");
    (pk.into_bytes().to_vec(), sig.to_vec())
}

fn hex(raw: &[u8]) -> String {
    raw.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn issuer_pk_for_alg(alg_id: i64) -> Vec<u8> {
    match alg_id {
        0x0102 => sign_mldsa65(&ISSUER_SEED, b"pk-probe", b"").0,
        0x0201 => {
            let (ml_pk, _sig) = sign_mldsa65(&[3u8; 32], b"pk-probe", b"");
            let ed_sk = SigningKey::from_bytes(&[4u8; 32]);
            let mut pk = ml_pk;
            pk.extend_from_slice(&ed_sk.verifying_key().to_bytes());
            pk
        }
        other => panic!("corpus issuer_alg_id {other} not in SD-JWT profile"),
    }
}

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

fn resign_issuer(segment: &str, alg_id: i64, expect: &str) -> String {
    let parts: Vec<&str> = segment.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return segment.to_string();
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    sign_issuer(alg_id, &signing_input, expect == "SDJWT_BAD_SIGNATURE")
}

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

fn signed_equivalent(vector: &Value) -> String {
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
    let holder_pk_hex = hex(&sign_mldsa65(&HOLDER_SEED, b"pk-probe", b"").0);
    for vector in vectors {
        let name = vector.get("name").and_then(Value::as_str).expect("name");
        let expect = vector.get("expect").and_then(Value::as_str).expect("expect");
        let alg_id = vector
            .get("issuer_alg_id")
            .and_then(Value::as_int)
            .expect("issuer_alg_id");
        let issuer_pk_hex = hex(&issuer_pk_for_alg(alg_id));
        let presentation = signed_equivalent(vector);
        let kb_json = match vector.get("kb") {
            Some(kb @ Value::Object(_)) => {
                let rows = vec![
                    (
                        "holder_alg_id".to_string(),
                        kb.get("holder_alg_id").expect("holder_alg_id").clone(),
                    ),
                    (
                        "holder_pk_hex".to_string(),
                        Value::String(holder_pk_hex.clone()),
                    ),
                    (
                        "holder_kid".to_string(),
                        kb.get("holder_kid").expect("holder_kid").clone(),
                    ),
                    ("aud".to_string(), kb.get("aud").expect("aud").clone()),
                    (
                        "nonce".to_string(),
                        kb.get("nonce").expect("nonce").clone(),
                    ),
                    ("now".to_string(), kb.get("now").expect("now").clone()),
                    (
                        "max_age_secs".to_string(),
                        kb.get("max_age_secs").expect("max_age_secs").clone(),
                    ),
                ];
                String::from_utf8(canonicalize(&Value::Object(rows)))
                    .expect("kb_json utf8")
            }
            _ => String::new(),
        };
        let out = verify_sd_jwt_v2(
            &presentation,
            u16::try_from(alg_id).expect("alg id fits"),
            &issuer_pk_hex,
            &kb_json,
        );
        let outcome = parse_out(&out);
        if expect == "PASS" {
            assert_eq!(
                outcome.get("ok"),
                Some(&Value::Bool(true)),
                "vector {name}: {out}"
            );
            assert_eq!(
                outcome.get("code").and_then(Value::as_str),
                Some("SDJWT_DISCLOSED_CLAIMS_CHECKED"),
                "vector {name}"
            );
            assert_eq!(
                outcome.get("kb_checked"),
                Some(&Value::Bool(!kb_json.is_empty())),
                "vector {name}"
            );
            if let Some(expected_claims) = vector.get("expect_claims") {
                let claims = outcome.get("claims").expect("claims present");
                assert_eq!(
                    canonicalize(claims),
                    canonicalize(expected_claims),
                    "vector {name} claims"
                );
            }
        } else {
            assert_eq!(code_of(&out), expect, "vector {name}");
        }
    }
}

#[test]
fn altered_signature_and_wrong_context_reject() {
    let issuer_pk_hex = hex(&sign_mldsa65(&ISSUER_SEED, b"pk-probe", b"").0);
    let header = b64url(b"{\"alg\":\"ML-DSA-65\",\"typ\":\"sd+jwt\"}");
    let payload = b64url(b"{\"sub\":\"x\"}");
    let signing_input = format!("{header}.{payload}");

    let (_pk, sig) = sign_mldsa65(&ISSUER_SEED, signing_input.as_bytes(), b"");
    let mut altered = sig.clone();
    altered[0] ^= 1;
    let presentation = format!("{signing_input}.{}~", b64url(&altered));
    let out = verify_sd_jwt_v2(&presentation, 0x0102, &issuer_pk_hex, "");
    assert_eq!(code_of(&out), "SDJWT_BAD_SIGNATURE");

    let (_pk, wrong_ctx_sig) =
        sign_mldsa65(&ISSUER_SEED, signing_input.as_bytes(), b"qor.wrong-context");
    let presentation = format!("{signing_input}.{}~", b64url(&wrong_ctx_sig));
    let out = verify_sd_jwt_v2(&presentation, 0x0102, &issuer_pk_hex, "");
    assert_eq!(code_of(&out), "SDJWT_BAD_SIGNATURE");
}
