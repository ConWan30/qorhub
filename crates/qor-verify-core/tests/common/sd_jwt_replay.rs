#![allow(dead_code)]
//! Shared deterministic signed-replay fixture builder for RFC 9901 SD-JWT
//! corpus vectors (T-0283 / T-0294).
//!
//! The frozen corpus (`docs/specs/v2/vectors/sd_jwt_v1_vectors.json`) carries
//! opaque signature bytes of exact registered length. This helper rebuilds
//! deterministic real ML-DSA-65 / RFC 10073 ML-DSA-65-Ed25519 signed
//! presentations from fixed seeds so every backend exercises real signature
//! verification without modifying frozen vectors.

use ed25519_dalek::{Signer as _, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use qor_verify_core::jcs::{canonicalize, parse_strict, Value};
use qor_verify_core::pq::{m_prime, sha256_32, RFC10073_LABEL};
use qor_verify_core::AlgorithmId;

pub const ISSUER_SEED: [u8; 32] = [7u8; 32];
pub const HOLDER_SEED: [u8; 32] = [9u8; 32];
pub const COMPOSITE_ML_SEED: [u8; 32] = [3u8; 32];
pub const COMPOSITE_ED_SEED: [u8; 32] = [4u8; 32];

pub fn b64url(raw: &[u8]) -> String {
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

pub fn b64url_decode(segment: &str) -> Vec<u8> {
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

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sign_mldsa65(seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
    let sig = sk
        .try_sign_with_seed(seed, msg, ctx)
        .expect("ml-dsa-65 fixture sign");
    (pk.into_bytes().to_vec(), sig.to_vec())
}

pub fn issuer_pk() -> Vec<u8> {
    sign_mldsa65(&ISSUER_SEED, b"pk-probe", b"").0
}

pub fn holder_pk() -> Vec<u8> {
    sign_mldsa65(&HOLDER_SEED, b"pk-probe", b"").0
}

pub fn composite_pk() -> Vec<u8> {
    let (ml_pk, _sig) = sign_mldsa65(&COMPOSITE_ML_SEED, b"pk-probe", b"");
    let ed_sk = SigningKey::from_bytes(&COMPOSITE_ED_SEED);
    let mut pk = ml_pk;
    pk.extend_from_slice(&ed_sk.verifying_key().to_bytes());
    pk
}

pub fn issuer_pk_for_alg(alg_id: i64) -> Vec<u8> {
    match alg_id {
        0x0102 => issuer_pk(),
        0x0201 => composite_pk(),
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
            let (_pk, ml_sig) = sign_mldsa65(&COMPOSITE_ML_SEED, &mp[..n], RFC10073_LABEL);
            let ed_sk = SigningKey::from_bytes(&COMPOSITE_ED_SEED);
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

pub fn signed_equivalent(vector: &Value) -> String {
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
    let mut segments: Vec<String> = presentation.split('~').map(str::to_string).collect();
    segments[0] = resign_issuer(&segments[0], alg_id, expect);
    let has_kb = segments.len() > 1 && segments.last().is_some_and(|last| last.contains('.'));
    if has_kb {
        let kb_index = segments.len() - 1;
        let prefix = format!("{}~", segments[..kb_index].join("~"));
        segments[kb_index] = resign_kb(&segments[kb_index], &prefix, expect);
    }
    segments.join("~")
}

pub struct SignedReplayCase {
    pub name: String,
    pub presentation: String,
    pub issuer_alg: AlgorithmId,
    pub issuer_pk: Vec<u8>,
    pub kb_json: String,
    pub kb_holder_kid: Option<String>,
    pub kb_aud: Option<String>,
    pub kb_nonce: Option<String>,
    pub kb_now: Option<i64>,
    pub kb_max_age_secs: Option<i64>,
}

pub fn build_signed_replay_cases(corpus_json: &str) -> (Vec<u8>, Vec<SignedReplayCase>) {
    let corpus = parse_strict(corpus_json.as_bytes()).expect("SD-JWT corpus parses");
    let vectors = corpus
        .get("vectors")
        .and_then(Value::as_array)
        .expect("SD-JWT corpus vectors");
    let hpk = holder_pk();
    let hpk_hex = hex_encode(&hpk);
    let mut out = Vec::with_capacity(vectors.len());
    for vector in vectors {
        let name = vector
            .get("name")
            .and_then(Value::as_str)
            .expect("vector name")
            .to_string();
        let alg_id = vector
            .get("issuer_alg_id")
            .and_then(Value::as_int)
            .expect("issuer_alg_id");
        let issuer_alg =
            AlgorithmId::from_u16(u16::try_from(alg_id).expect("alg id fits"))
                .expect("alg id registered");
        let issuer_pk = issuer_pk_for_alg(alg_id);
        let presentation = signed_equivalent(vector);
        let (kb_json, kb_holder_kid, kb_aud, kb_nonce, kb_now, kb_max_age_secs) =
            match vector.get("kb") {
                Some(Value::Object(_)) => {
                    let kb = vector.get("kb").expect("kb object");
                    let kid = kb
                        .get("holder_kid")
                        .and_then(Value::as_str)
                        .expect("holder_kid")
                        .to_string();
                    let aud = kb
                        .get("aud")
                        .and_then(Value::as_str)
                        .expect("aud")
                        .to_string();
                    let nonce = kb
                        .get("nonce")
                        .and_then(Value::as_str)
                        .expect("nonce")
                        .to_string();
                    let now = kb.get("now").and_then(Value::as_int).expect("now");
                    let max_age = kb
                        .get("max_age_secs")
                        .and_then(Value::as_int)
                        .expect("max_age_secs");
                    let kb_val = Value::Object(vec![
                        ("aud".into(), Value::String(aud.clone())),
                        ("holder_alg_id".into(), Value::Int(i64::from(AlgorithmId::MlDsa65.id()))),
                        ("holder_kid".into(), Value::String(kid.clone())),
                        ("holder_pk_hex".into(), Value::String(hpk_hex.clone())),
                        ("max_age_secs".into(), Value::Int(max_age)),
                        ("nonce".into(), Value::String(nonce.clone())),
                        ("now".into(), Value::Int(now)),
                    ]);
                    let kb_str = String::from_utf8(canonicalize(&kb_val)).expect("kb json utf8");
                    (kb_str, Some(kid), Some(aud), Some(nonce), Some(now), Some(max_age))
                }
                _ => (String::new(), None, None, None, None, None),
            };
        out.push(SignedReplayCase {
            name,
            presentation,
            issuer_alg,
            issuer_pk,
            kb_json,
            kb_holder_kid,
            kb_aud,
            kb_nonce,
            kb_now,
            kb_max_age_secs,
        });
    }
    (hpk, out)
}
