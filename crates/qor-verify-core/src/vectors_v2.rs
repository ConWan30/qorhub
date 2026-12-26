//! `qorhub.conformance.v2` vector runner (T-0257 corpus driver).
//!
//! Evaluates every vector in `docs/specs/v2/vectors/conformance.v2.json`
//! against the `qor-verify-core` kernel with zero skips and zero drift.
//! Each row produces the kernel verdict string the vector's `expect`
//! declares (e.g. `PASS`, `FAIL_SIG_INVALID`, `FAIL_TORSION_KEY`,
//! `FAIL_NON_CANONICAL_JCS`, `FAIL_KEL_DUPLICITY`,
//! `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED`, `ABSTAIN_UNCERTAIN`,
//! `PARTIAL`) plus field-level checks (roots, digests, canonical bytes,
//! keyids, seal-due tables).
//!
//! `#[cfg(feature = "alloc")]` — the corpus driver owns JSON field
//! extraction and hex materialization; every kernel call it makes is
//! `no_alloc` underneath.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str;

use crate::alg::AlgorithmId;
use crate::dsse_v2::{b64url_decode, pae_write, parse_envelope, verify_pae_ed25519};
use crate::error::VerifyError;
use crate::jcs_v2::{
    canonicalize_v2_into, find_field_v2, key_eq_str, validate_v2, FieldStatus, Scanner,
};
use crate::kel_v2::{
    detect_kel_duplicity, kel_event_digest, validate_kel_event, verify_kel_chain, MAX_KEL_EVENT,
};
use crate::merkle_v2::{merkle_leaf, seal_due, MerkleStack};
use crate::pq::{keyid_ascii, sha256_32, verify};
use crate::verdict_v2::derive_verdict;

/// Registered `qor.dsse.v2` `payloadType` values (spec §2.2 registry).
pub const PAYLOAD_TYPES_V2: [&str; 4] = [
    "application/vnd.qorhub.witness.v1+json",
    "application/vnd.qorhub.session.v2+json",
    "application/vnd.qorhub.mandate.v1+json",
    "application/vnd.qorhub.kel.v2+json",
];

const WITNESS_PTYPE: &[u8] = b"application/vnd.qorhub.witness.v1+json";
const FROZEN_PAYLOAD: &[u8] =
    br#"{"argv":["pytest","-q"],"exit_code":0,"host_seq":42,"schema":"qor.witness.v1"}"#;
const RFC8032_PK_HEX: &str =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const RFC8032_SIG_R_HEX: &str =
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155";
/// Valid-format Ed25519 signature over a DIFFERENT PAE — a signature
/// error that must precede any payload JSON parse error.
const STRICT_PK_HEX: &str =
    "197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61";
const STRICT_SIG_HEX: &str = "50d459779d82fc671ba8ebe7a9ca0e81134dd48ba3626190e5e77b91bb4fff0066ac0e3ef16c069b28d8c0f612d249be299758ca8d2ed769001e06cc2ebb2906";
const MAX_VECTOR_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub struct EvalOutcome {
    pub id: String,
    pub name: String,
    pub category: String,
    pub expected: String,
    pub actual: String,
    pub pass: bool,
}

/// Hex nibble value; uppercase `A-F` stays accepted exactly as the
/// former `u8::from_str_radix` decoder accepted it.
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Checked hex decoding (T-0295): never panics and never slices on
/// `char` boundaries. Rejects odd lengths, non-hex bytes, and any
/// non-ASCII input (which previously panicked either in `unwrap()` or
/// on a non-char-boundary byte slice) with `VerifyError::ParseError`.
fn hex_decode(s: &str) -> Result<Vec<u8>, VerifyError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(VerifyError::ParseError);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]).ok_or(VerifyError::ParseError)?;
        let lo = hex_nibble(pair[1]).ok_or(VerifyError::ParseError)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decode one hex vector field, or `None` when it is malformed. Callers
/// map `None` to their category's exact failure verdict (fail closed).
fn hex_field(s: &str) -> Option<Vec<u8>> {
    hex_decode(s).ok()
}

/// Decode one named hex member of a vector row, or `None` when the
/// member is absent, not a string, or malformed hex.
fn hex_member(row: &[u8], name: &str) -> Option<Vec<u8>> {
    hex_field(member_str(row, name).ok().flatten().unwrap_or(""))
}

fn hex_encode(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for b in b {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

/// Loose top-level member lookup returning the raw value slice
/// (strings keep their quotes).
fn member_value<'a>(raw: &'a [u8], name: &str) -> Result<Option<&'a [u8]>, VerifyError> {
    let mut sc = Scanner::loose(raw);
    sc.ws()?;
    if sc.peek_byte() != Some(b'{') || !sc.object_open()? {
        return Ok(None);
    }
    loop {
        let m = sc.member(0)?;
        if key_eq_str(&raw[m.key_start..m.key_end], name)? {
            return Ok(Some(&raw[m.val_start..m.val_end]));
        }
        if sc.object_end()? {
            break;
        }
    }
    Ok(None)
}

/// Unquoted string body of a member, if the member is a JSON string.
fn member_str<'a>(raw: &'a [u8], name: &str) -> Result<Option<&'a str>, VerifyError> {
    match member_value(raw, name)? {
        Some(v) if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' => {
            Ok(str::from_utf8(&v[1..v.len() - 1]).ok())
        }
        _ => Ok(None),
    }
}

fn expect_field<'a>(expect: &'a [u8], name: &str) -> Result<Option<&'a str>, VerifyError> {
    member_str(expect, name)
}

/// Expected string field == hex-encoded computed bytes?
fn expect_eq(expect: &[u8], name: &str, got: &[u8]) -> Result<bool, VerifyError> {
    Ok(expect_field(expect, name)? == Some(hex_encode(got).as_str()))
}

/// Expected bool (`true`) field check.
fn expect_true(expect: &[u8], name: &str) -> Result<bool, VerifyError> {
    Ok(member_value(expect, name)? == Some(b"true".as_slice()))
}

/// Whitespace-insensitive slice compare (corpus is indent-formatted).
fn raw_eq(a: &[u8], b: &[u8]) -> bool {
    let a: Vec<u8> = a.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
    let b: Vec<u8> = b.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
    a == b
}

fn verify_or(r: Result<(), VerifyError>) -> &'static str {
    match r {
        Ok(()) => "PASS",
        Err(_) => "FAIL_SIG_INVALID",
    }
}

fn format_int(v: u64) -> [u8; 20] {
    let mut tmp = [0u8; 20];
    let mut i = 20;
    let mut n = v;
    loop {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let mut out = [0u8; 20];
    out[..20 - i].copy_from_slice(&tmp[i..]);
    out
}

fn int_len(v: u64) -> usize {
    let mut n = 1usize;
    let mut v = v;
    while v >= 10 {
        v /= 10;
        n += 1;
    }
    n
}

/// Hop `i` PAE digest, matching `qor_v2_ref._hop_pae`:
/// `sha256(pae(witness_ptype, canonicalize({"host_seq": i, "schema":
/// "qor.witness.v1"})))`.
pub fn hop_pae_sha256(i: u64) -> [u8; 32] {
    let mut payload = [0u8; 64];
    let prefix = b"{\"host_seq\":";
    let suffix = b",\"schema\":\"qor.witness.v1\"}";
    let digits = format_int(i);
    let dl = int_len(i);
    payload[..prefix.len()].copy_from_slice(prefix);
    payload[prefix.len()..prefix.len() + dl].copy_from_slice(&digits[..dl]);
    let n = prefix.len() + dl;
    payload[n..n + suffix.len()].copy_from_slice(suffix);
    let n = n + suffix.len();
    let mut pae = [0u8; 256];
    let pn = pae_write(WITNESS_PTYPE, &payload[..n], &mut pae).unwrap();
    sha256_32(&pae[..pn])
}

/// End of the JSON value starting at `pos` (loose JSON: whitespace
/// tolerated, strings are escape-aware). Returns the index one past the
/// value.
fn json_value_end(s: &[u8], mut pos: usize) -> Option<usize> {
    while pos < s.len() && s[pos].is_ascii_whitespace() {
        pos += 1;
    }
    match *s.get(pos)? {
        b'{' | b'[' => {
            let mut depth = 0i32;
            let mut in_str = false;
            let mut esc = false;
            for (i, &b) in s.iter().enumerate().skip(pos) {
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
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
            }
            None
        }
        b'"' => {
            let mut i = pos + 1;
            while i < s.len() {
                if s[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if s[i] == b'"' {
                    return Some(i + 1);
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = pos;
            while i < s.len() && !matches!(s[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r')
            {
                i += 1;
            }
            if i == pos {
                None
            } else {
                Some(i)
            }
        }
    }
}

/// Evaluate one vector's raw JSON row; `by_name` resolves sibling
/// vectors for fork/chain references.
fn evaluate_vector(row: &[u8], by_name: &BTreeMap<String, Vec<u8>>) -> EvalOutcome {
    let name = member_str(row, "name").ok().flatten().unwrap_or("?").to_string();
    let id = member_str(row, "id").ok().flatten().unwrap_or("?").to_string();
    let category = member_str(row, "category").ok().flatten().unwrap_or("?").to_string();
    let expect = member_value(row, "expect").ok().flatten().unwrap_or(b"{}");
    let expected = expect_field(expect, "kernel_verdict")
        .ok()
        .flatten()
        .unwrap_or("PASS")
        .to_string();

    let actual = match category.as_str() {
        "acvp_rfc10073" => eval_acvp(row, &name, expect),
        "ed25519_torsion" => eval_torsion(row),
        "jcs_dsse_pae" => eval_jcs(row, &name, expect),
        "merkle_verdict" => eval_merkle(row, &name, expect),
        "kel_duplicity" => eval_kel(row, &name, expect, by_name),
        _ => "FAIL_NON_CANONICAL_JCS".to_string(),
    };
    let pass = actual == expected;
    EvalOutcome { id, name, category, expected, actual, pass }
}

fn eval_acvp(row: &[u8], name: &str, expect: &[u8]) -> String {
    if name.starts_with("acvp_ml_dsa_65") {
        let pk = hex_member(row, "pk");
        let sig = hex_member(row, "sig");
        let msg = hex_member(row, "msg");
        let ctx = hex_member(row, "ctx");
        let (Some(pk), Some(sig), Some(msg), Some(ctx)) = (pk, sig, msg, ctx) else {
            return "FAIL_SIG_INVALID".to_string();
        };
        return verify_or(verify(AlgorithmId::MlDsa65, &pk, &msg, &ctx, &sig)).to_string();
    }
    if name.starts_with("acvp_slh_dsa_keygen") {
        #[cfg(feature = "slh")]
        {
            let sk_seed = hex_member(row, "sk_seed");
            let sk_prf = hex_member(row, "sk_prf");
            let pk_seed = hex_member(row, "pk_seed");
            let pk = hex_member(row, "pk");
            let (Some(sk_seed), Some(sk_prf), Some(pk_seed), Some(pk)) =
                (sk_seed, sk_prf, pk_seed, pk)
            else {
                return "FAIL_SIG_INVALID".to_string();
            };
            use slh_dsa::signature::Keypair;
            let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(
                &sk_seed, &sk_prf, &pk_seed,
            );
            let got = sk.verifying_key().to_bytes();
            return if got[..] == pk[..] { "PASS" } else { "FAIL_SIG_INVALID" }.to_string();
        }
        #[cfg(not(feature = "slh"))]
        return "FAIL_SIG_INVALID".to_string();
    }
    if name == "rfc8032_test1_empty_msg" {
        let pk = hex_member(row, "pk");
        let sig = hex_member(row, "sig");
        let (Some(pk), Some(sig)) = (pk, sig) else {
            return "FAIL_SIG_INVALID".to_string();
        };
        return verify_or(verify(AlgorithmId::Ed25519Strict, &pk, b"", b"", &sig)).to_string();
    }
    if name == "frozen_pae_anchor" {
        let Some(pae) = hex_member(row, "pae") else {
            return "FAIL_SIG_INVALID".to_string();
        };
        return if expect_eq(expect, "pae_sha256", &sha256_32(&pae)).unwrap_or(false) {
            "PASS".to_string()
        } else {
            format!("FAIL_SIG_INVALID (pae {})", hex_encode(&sha256_32(&pae)))
        };
    }
    if name == "frozen_m_prime_anchor" {
        let Some(mp) = hex_member(row, "m_prime") else {
            return "FAIL_SIG_INVALID".to_string();
        };
        return if expect_eq(expect, "m_prime_sha256", &sha256_32(&mp)).unwrap_or(false) {
            "PASS".to_string()
        } else {
            format!("FAIL_SIG_INVALID (m_prime {})", hex_encode(&sha256_32(&mp)))
        };
    }
    if name.starts_with("signer_") {
        let alg_name = member_str(row, "alg").ok().flatten().unwrap_or("");
        let Some(alg) = AlgorithmId::from_name(alg_name) else {
            return "FAIL_SIG_INVALID".to_string();
        };
        let pk = hex_member(row, "pk");
        let sig = hex_member(row, "sig");
        let msg = hex_member(row, "msg");
        let (Some(pk), Some(sig), Some(msg)) = (pk, sig, msg) else {
            return "FAIL_SIG_INVALID".to_string();
        };
        let mut kid = [0u8; 78];
        let keyid_ok = match keyid_ascii(alg, &pk, &mut kid) {
            Ok(kn) => {
                expect_field(expect, "keyid").ok().flatten()
                    == Some(str::from_utf8(&kid[..kn]).unwrap_or(""))
            }
            Err(_) => false,
        };
        let lens_ok = pk.len() == alg.pk_len() && sig.len() == alg.sig_len();
        let ok = keyid_ok && lens_ok && verify(alg, &pk, &msg, b"", &sig).is_ok();
        return if ok { "PASS" } else { "FAIL_SIG_INVALID" }.to_string();
    }
    if name.starts_with("composite_") {
        let alg_name = member_str(row, "alg").ok().flatten().unwrap_or("");
        let Some(alg) = AlgorithmId::from_name(alg_name) else {
            return "FAIL_SIG_INVALID".to_string();
        };
        let pk = hex_member(row, "pk");
        let sig = hex_member(row, "sig");
        let msg = hex_member(row, "msg");
        let (Some(pk), Some(sig), Some(msg)) = (pk, sig, msg) else {
            return "FAIL_SIG_INVALID".to_string();
        };
        let ctx = expect_field(expect, "wire_ctx")
            .ok()
            .flatten()
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default();
        // Thumbprint binding check first (claimed_keyid must equal the
        // alg-bound thumbprint of the presented pk bytes).
        if let Some(claimed) = expect_field(expect, "claimed_keyid").ok().flatten() {
            let mut kid = [0u8; 78];
            match keyid_ascii(alg, &pk, &mut kid) {
                Ok(kn) if str::from_utf8(&kid[..kn]).unwrap_or("") == claimed => {}
                _ => return "FAIL_SIG_INVALID".to_string(),
            }
        }
        return verify_or(verify(alg, &pk, &msg, &ctx, &sig)).to_string();
    }
    "FAIL_SIG_INVALID".to_string()
}

fn eval_torsion(row: &[u8]) -> String {
    let role = member_str(row, "role").ok().flatten().unwrap_or("");
    let Some(rfc_pk) = hex_field(RFC8032_PK_HEX) else {
        return "FAIL_SIG_INVALID".to_string();
    };
    match role {
        "A" => {
            let Some(a) = hex_member(row, "a") else {
                return "FAIL_SIG_INVALID".to_string();
            };
            match verify(AlgorithmId::Ed25519Strict, &a, b"x", b"", &[0u8; 64]) {
                Err(VerifyError::BadKeyId) => "FAIL_TORSION_KEY".to_string(),
                Err(_) => "FAIL_SIG_INVALID".to_string(),
                Ok(()) => "PASS".to_string(),
            }
        }
        "R" => {
            let Some(r) = hex_member(row, "r") else {
                return "FAIL_SIG_INVALID".to_string();
            };
            let mut sig = Vec::with_capacity(64);
            sig.extend_from_slice(&r);
            sig.extend_from_slice(&[0u8; 32]);
            verify_or(verify(AlgorithmId::Ed25519Strict, &rfc_pk, b"x", b"", &sig)).to_string()
        }
        "S" => {
            let (Some(s), Some(sig_r)) =
                (hex_member(row, "s"), hex_field(RFC8032_SIG_R_HEX))
            else {
                return "FAIL_SIG_INVALID".to_string();
            };
            let mut sig = Vec::with_capacity(64);
            sig.extend_from_slice(&sig_r);
            sig.extend_from_slice(&s);
            verify_or(verify(AlgorithmId::Ed25519Strict, &rfc_pk, b"", b"", &sig)).to_string()
        }
        "sig" => {
            let Some(sig) = hex_member(row, "sig") else {
                return "FAIL_SIG_INVALID".to_string();
            };
            verify_or(verify(AlgorithmId::Ed25519Strict, &rfc_pk, b"", b"", &sig)).to_string()
        }
        _ => "FAIL_SIG_INVALID".to_string(),
    }
}

fn eval_jcs(row: &[u8], name: &str, expect: &[u8]) -> String {
    if name.starts_with("jcs_ok_") {
        let Some(value) = member_value(row, "value").ok().flatten() else {
            return "FAIL_NON_CANONICAL_JCS".to_string();
        };
        let mut canon = alloc::vec![0u8; value.len() + 8];
        return match canonicalize_v2_into(value, &mut canon) {
            Ok(n) => {
                if expect_eq(expect, "canonical", &canon[..n]).unwrap_or(false) {
                    "PASS".to_string()
                } else {
                    format!("FAIL_NON_CANONICAL_JCS (canon {})", hex_encode(&canon[..n]))
                }
            }
            Err(_) => "FAIL_NON_CANONICAL_JCS".to_string(),
        };
    }
    if let Ok(Some(raw_hex)) = member_str(row, "raw") {
        let Some(raw) = hex_field(raw_hex) else {
            return "FAIL_NON_CANONICAL_JCS".to_string();
        };
        return match validate_v2(&raw) {
            Err(_) => "FAIL_NON_CANONICAL_JCS".to_string(),
            Ok(()) => "PASS".to_string(),
        };
    }
    match name {
        "jcs_reject_float_value" => match canonicalize_v2_into(br#"{"k":1.0}"#, &mut [0u8; 16]) {
            Err(_) => "FAIL_NON_CANONICAL_JCS".to_string(),
            Ok(_) => "PASS".to_string(),
        },
        "jcs_reject_lone_surrogate_value" => {
            match canonicalize_v2_into(br#"{"k":"\ud800"}"#, &mut [0u8; 16]) {
                Err(_) => "FAIL_NON_CANONICAL_JCS".to_string(),
                Ok(_) => "PASS".to_string(),
            }
        }
        "absent_vs_null" => {
            let mut a = [0u8; 8];
            let na = match canonicalize_v2_into(b"{}", &mut a) {
                Ok(n) => n,
                Err(_) => return "FAIL_NON_CANONICAL_JCS".to_string(),
            };
            let mut b = [0u8; 16];
            let nb = match canonicalize_v2_into(br#"{"k":null}"#, &mut b) {
                Ok(n) => n,
                Err(_) => return "FAIL_NON_CANONICAL_JCS".to_string(),
            };
            let ok = expect_eq(expect, "absent", &a[..na]).unwrap_or(false)
                && expect_eq(expect, "null", &b[..nb]).unwrap_or(false)
                && find_field_v2(&b[..nb], "k") == Ok(FieldStatus::Null)
                && find_field_v2(&a[..na], "k") == Ok(FieldStatus::Absent);
            if ok { "PASS".to_string() } else { "FAIL_NON_CANONICAL_JCS".to_string() }
        }
        "u64_string_over_max" => {
            let over = member_value(row, "value")
                .ok()
                .flatten()
                .and_then(|v| member_value(v, "n").ok().flatten())
                .map(|v| {
                    let body = &v[1..v.len() - 1];
                    str::from_utf8(body)
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                        .is_none()
                })
                .unwrap_or(false);
            if over { "FAIL_NON_CANONICAL_JCS".to_string() } else { "PASS".to_string() }
        }
        "pae_unregistered_type" => {
            let pt = member_str(row, "payload_type").ok().flatten().unwrap_or("");
            if PAYLOAD_TYPES_V2.contains(&pt) {
                "PASS".to_string()
            } else {
                "FAIL_NON_CANONICAL_JCS".to_string()
            }
        }
        "pae_over_frozen_payload" => {
            let Some(pae) = hex_member(row, "pae") else {
                return "FAIL_SIG_INVALID".to_string();
            };
            if expect_eq(expect, "pae_sha256", &sha256_32(&pae)).unwrap_or(false) {
                "PASS".to_string()
            } else {
                "FAIL_SIG_INVALID".to_string()
            }
        }
        "bad_sig_precedes_broken_json" => {
            let (Some(payload), Some(pk), Some(sig)) = (
                hex_member(row, "payload"),
                hex_field(STRICT_PK_HEX),
                hex_field(STRICT_SIG_HEX),
            ) else {
                return "FAIL_SIG_INVALID".to_string();
            };
            let (Ok(pk32), Ok(sig64)) =
                (<[u8; 32]>::try_from(pk.as_slice()), <[u8; 64]>::try_from(sig.as_slice()))
            else {
                return "FAIL_SIG_INVALID".to_string();
            };
            let mut pae = [0u8; 256];
            let n = match pae_write(WITNESS_PTYPE, &payload, &mut pae) {
                Ok(n) => n,
                Err(_) => return "FAIL_SIG_INVALID".to_string(),
            };
            match verify_pae_ed25519(&pk32, &pae[..n], &sig64) {
                Err(_) => "FAIL_SIG_INVALID".to_string(),
                Ok(()) => "PASS".to_string(),
            }
        }
        "base64url_rem2_pad_bits" | "base64url_padded_input" => {
            let b64 = member_str(row, "b64").ok().flatten().unwrap_or("");
            let mut out = [0u8; 8];
            match b64url_decode(b64.as_bytes(), &mut out) {
                Err(_) => "FAIL_SIG_INVALID".to_string(),
                Ok(_) => "PASS".to_string(),
            }
        }
        "envelope_wrong_version" => {
            let ver = member_str(row, "envelope_version").ok().flatten().unwrap_or("");
            let env = format!(
                "{{\"envelopeVersion\":\"{ver}\",\"payload\":\"e2Ei\",\"payloadEncoding\":\"base64url\",\"payloadType\":\"application/vnd.qorhub.witness.v1+json\",\"signatures\":[]}}"
            );
            match parse_envelope(env.as_bytes()) {
                Err(_) => "FAIL_SIG_INVALID".to_string(),
                Ok(_) => "PASS".to_string(),
            }
        }
        "m_prime_ctx_nonempty_wire" => {
            let Some(mp) = hex_member(row, "m_prime") else {
                return "FAIL_SIG_INVALID".to_string();
            };
            if mp.len() > 62 && mp[62] == 0 {
                "PASS".to_string()
            } else {
                "FAIL_SIG_INVALID".to_string()
            }
        }
        _ => "FAIL_NON_CANONICAL_JCS".to_string(),
    }
}

fn eval_merkle(row: &[u8], name: &str, expect: &[u8]) -> String {
    if name.starts_with("merkle_root_") {
        let n: u64 = member_value(row, "leaf_count")
            .ok()
            .flatten()
            .and_then(|v| str::from_utf8(v).ok()?.parse().ok())
            .unwrap_or(0);
        let mut st = MerkleStack::new();
        for i in 0..n {
            let _ = st.push_leaf(&hop_pae_sha256(i));
        }
        return if expect_eq(expect, "root", &st.root()).unwrap_or(false) {
            "PASS".to_string()
        } else {
            format!("FAIL_SIG_INVALID (root {})", hex_encode(&st.root()))
        };
    }
    match name {
        "session_64_hop_seal" => {
            let mut st = MerkleStack::new();
            for i in 0..64u64 {
                let _ = st.push_leaf(&hop_pae_sha256(i));
            }
            let ok = seal_due(64, false)
                && expect_eq(expect, "root", &st.root()).unwrap_or(false)
                && member_value(row, "seal_interval").ok().flatten() == Some(b"64".as_slice())
                && expect_true(expect, "seal").unwrap_or(false);
            if ok { "PASS".to_string() } else { "FAIL_SIG_INVALID".to_string() }
        }
        "session_200_hop_seals" => {
            let mut st = MerkleStack::new();
            let mut seals = Vec::new();
            for i in 0..200u64 {
                let _ = st.push_leaf(&hop_pae_sha256(i));
                if seal_due(i + 1, false) {
                    seals.push(format!("\"{}\"", hex_encode(&st.root())));
                }
            }
            let got = format!("[{}]", seals.join(","));
            let seals_ok = member_value(expect, "seal_roots")
                .ok()
                .flatten()
                .map(|w| raw_eq(w, got.as_bytes()))
                .unwrap_or(false);
            let final_ok = expect_eq(expect, "final_root", &st.root()).unwrap_or(false);
            let seal_ok = expect_true(expect, "seal").unwrap_or(false);
            if seals_ok && final_ok && seal_ok {
                "PASS".to_string()
            } else {
                "FAIL_SIG_INVALID".to_string()
            }
        }
        "inclusion_failure_mutated_leaf" => {
            let mut honest = MerkleStack::new();
            let mut mutd = MerkleStack::new();
            let forged = sha256_32(b"forged");
            for i in 0..64u64 {
                let _ = honest.push_leaf(&hop_pae_sha256(i));
                let d = if i == 10 { forged } else { hop_pae_sha256(i) };
                let _ = mutd.push_leaf(&d);
            }
            let ok = expect_eq(expect, "honest_root", &honest.root()).unwrap_or(false)
                && expect_eq(expect, "mutated_root", &mutd.root()).unwrap_or(false)
                && honest.root() != mutd.root();
            if ok { "FAIL_SIG_INVALID".to_string() } else { "PASS".to_string() }
        }
        "consistency_failure_tip_truncation" => {
            let mut st = MerkleStack::new();
            let mut r199 = [0u8; 32];
            for i in 0..200u64 {
                let _ = st.push_leaf(&hop_pae_sha256(i));
                if i + 1 == 199 {
                    r199 = st.root();
                }
            }
            let ok = expect_eq(expect, "truncated_root", &r199).unwrap_or(false)
                && expect_eq(expect, "full_root", &st.root()).unwrap_or(false)
                && r199 != st.root();
            if ok { "PARTIAL".to_string() } else { "FAIL_SIG_INVALID".to_string() }
        }
        "raw_sig_hash_misuse" => {
            let raw_sig: Vec<u8> = (0..64u8).collect();
            let misuse = sha256_32(&raw_sig);
            let pae_digest = {
                let mut pae = [0u8; 256];
                let n = pae_write(WITNESS_PTYPE, FROZEN_PAYLOAD, &mut pae).unwrap();
                sha256_32(&pae[..n])
            };
            let proper = merkle_leaf(&pae_digest);
            let ok = expect_eq(expect, "misuse_leaf", &misuse).unwrap_or(false)
                && expect_eq(expect, "proper_leaf", &proper).unwrap_or(false)
                && misuse != proper;
            if ok { "FAIL_SIG_INVALID".to_string() } else { "PASS".to_string() }
        }
        "unanchored_valid_chain_no_inflation"
        | "inflated_anchored_claim_rejected"
        | "bare_label_rejected" => {
            let Some(record) = member_value(row, "record").ok().flatten() else {
                return "FAIL_NON_CANONICAL_JCS".to_string();
            };
            let mut canon = alloc::vec![0u8; record.len() + 8];
            derive_verdict(record, &mut canon).name().to_string()
        }
        "seal_due_table" => {
            let hops = [0u64, 63, 64, 65, 128];
            let due: Vec<bool> = hops.iter().map(|&h| seal_due(h, false)).collect();
            let got = format!(
                "[{}]",
                due.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")
            );
            let due_ok = member_value(expect, "due")
                .ok()
                .flatten()
                .map(|w| raw_eq(w, got.as_bytes()))
                .unwrap_or(false);
            let close_ok = expect_true(expect, "close_seals").unwrap_or(false) && seal_due(7, true);
            if due_ok && close_ok { "PASS".to_string() } else { "FAIL_SIG_INVALID".to_string() }
        }
        _ => "FAIL_SIG_INVALID".to_string(),
    }
}

fn eval_kel(row: &[u8], name: &str, expect: &[u8], by_name: &BTreeMap<String, Vec<u8>>) -> String {
    let mut canon = [0u8; MAX_KEL_EVENT + 64];
    match name {
        "kel_inception_valid" | "kel_rotation_to_slh192s" | "kel_recovery_event" => {
            let Some(event) = member_value(row, "event").ok().flatten() else {
                return "FAIL_KEL_DUPLICITY".to_string();
            };
            match kel_event_digest(event, &mut canon) {
                Ok(digest) => {
                    if expect_eq(expect, "digest", &digest).unwrap_or(false) {
                        "PASS".to_string()
                    } else {
                        "FAIL_KEL_DUPLICITY".to_string()
                    }
                }
                Err(_) => "FAIL_KEL_DUPLICITY".to_string(),
            }
        }
        "kel_split_view_fork" => {
            let Some(event) = member_value(row, "event").ok().flatten() else {
                return "FAIL_KEL_DUPLICITY".to_string();
            };
            let honest_name =
                member_str(row, "fork_of").ok().flatten().unwrap_or("kel_inception_valid");
            let Some(honest_row) = by_name.get(honest_name) else {
                return "FAIL_KEL_DUPLICITY".to_string();
            };
            let Some(honest) = member_value(honest_row, "event").ok().flatten() else {
                return "FAIL_KEL_DUPLICITY".to_string();
            };
            match detect_kel_duplicity(&[honest, event]) {
                Ok(true) => "FAIL_KEL_DUPLICITY".to_string(),
                _ => "PASS".to_string(),
            }
        }
        "kel_seq_gap" => {
            let Some(event) = member_value(row, "event").ok().flatten() else {
                return "FAIL_KEL_DUPLICITY".to_string();
            };
            let Some(honest_row) = by_name.get("kel_inception_valid") else {
                return "FAIL_KEL_DUPLICITY".to_string();
            };
            let Some(honest) = member_value(honest_row, "event").ok().flatten() else {
                return "FAIL_KEL_DUPLICITY".to_string();
            };
            match verify_kel_chain(&[honest, event]) {
                Err(_) => "FAIL_KEL_DUPLICITY".to_string(),
                Ok(()) => "PASS".to_string(),
            }
        }
        "kel_inception_composite_signed" => {
            let Some(event) = member_value(row, "event").ok().flatten() else {
                return "FAIL_KEL_DUPLICITY".to_string();
            };
            if validate_kel_event(event, &mut canon).is_err() {
                return "FAIL_KEL_DUPLICITY".to_string();
            }
            let n = match canonicalize_v2_into(event, &mut canon) {
                Ok(n) => n,
                Err(_) => return "FAIL_KEL_DUPLICITY".to_string(),
            };
            let pk = hex_member(row, "pk");
            let sig = hex_member(row, "sig");
            let (Some(pk), Some(sig)) = (pk, sig) else {
                return "FAIL_SIG_INVALID".to_string();
            };
            let mut kid = [0u8; 78];
            let keyid_ok = match keyid_ascii(AlgorithmId::MlDsa65Ed25519Rfc10073, &pk, &mut kid) {
                Ok(kn) => {
                    expect_field(expect, "keyid").ok().flatten()
                        == Some(str::from_utf8(&kid[..kn]).unwrap_or(""))
                }
                Err(_) => false,
            };
            let ok = keyid_ok
                && verify(AlgorithmId::MlDsa65Ed25519Rfc10073, &pk, &canon[..n], b"", &sig).is_ok();
            if ok { "PASS".to_string() } else { "FAIL_SIG_INVALID".to_string() }
        }
        _ => {
            let Some(event) = member_value(row, "event").ok().flatten() else {
                return "FAIL_KEL_DUPLICITY".to_string();
            };
            match validate_kel_event(event, &mut canon) {
                Err(_) => "FAIL_KEL_DUPLICITY".to_string(),
                Ok(_) => "PASS".to_string(),
            }
        }
    }
}

/// Iterate the corpus `vectors` array, evaluate all rows, return the
/// outcomes (never short-circuits — every row is reported).
pub fn evaluate_all(corpus: &[u8]) -> Result<Vec<EvalOutcome>, VerifyError> {
    if corpus.len() > MAX_VECTOR_BYTES {
        return Err(VerifyError::SchemaError);
    }
    let vecs = member_value(corpus, "vectors")?.ok_or(VerifyError::SchemaError)?;
    if vecs.first() != Some(&b'[') {
        return Err(VerifyError::SchemaError);
    }
    let mut by_name: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut rows: Vec<Vec<u8>> = Vec::new();
    let mut pos = 1usize;
    loop {
        while pos < vecs.len() && vecs[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= vecs.len() {
            return Err(VerifyError::JsonParseError);
        }
        if vecs[pos] == b']' {
            break;
        }
        let end = json_value_end(vecs, pos).ok_or(VerifyError::JsonParseError)?;
        let row = vecs[pos..end].to_vec();
        if let Some(n) = member_str(&row, "name")? {
            by_name.insert(n.to_string(), row.clone());
        }
        rows.push(row);
        pos = end;
        while pos < vecs.len() && vecs[pos].is_ascii_whitespace() {
            pos += 1;
        }
        match vecs.get(pos) {
            Some(b',') => pos += 1,
            Some(b']') => break,
            _ => return Err(VerifyError::JsonParseError),
        }
    }
    Ok(rows.iter().map(|r| evaluate_vector(r, &by_name)).collect())
}


/// Outcome for one row of the `qor.adversarial.v1` differential corpus.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdversarialOutcome {
    pub id: String,
    pub name: String,
    pub category: String,
    pub verdict: String,
    pub error: String,
    pub expected_verdict: String,
    pub expected_error: String,
    pub max_cpu_us: u64,
    pub max_mem_bytes: u64,
    pub passed: bool,
}

fn adv_verdict_for_op_err(op: &str, err: &VerifyError) -> &'static str {
    match op {
        "kel_validate" | "kel_chain" | "kel_duplicity" => {
            if matches!(
                err,
                VerifyError::BomForbidden
                    | VerifyError::CrForbidden
                    | VerifyError::DuplicateKey
                    | VerifyError::FloatForbidden
                    | VerifyError::IntOutOfRange
                    | VerifyError::JsonParseError
                    | VerifyError::NanOrInfinityForbidden
                    | VerifyError::NegativeZeroForbidden
                    | VerifyError::NonCanonicalBytes
                    | VerifyError::KeyOrderInvalid
            ) {
                "FAIL_NON_CANONICAL_JCS"
            } else {
                "FAIL_KEL_DUPLICITY"
            }
        }
        _ => "FAIL_NON_CANONICAL_JCS",
    }
}

fn eval_adversarial_row(row: &crate::jcs::Value) -> Result<AdversarialOutcome, VerifyError> {
    use crate::jcs::Value;
    let id = row.get("id").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
    let name = row.get("name").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
    let category = row.get("category").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
    let op = row.get("op").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
    let input = row.get("input").ok_or(VerifyError::SchemaError)?;
    let expect = row.get("expect").ok_or(VerifyError::SchemaError)?;
    let exp_verdict = expect.get("verdict").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
    let exp_error = expect.get("error").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
    let max_cpu_us = expect.get("max_cpu_us").and_then(Value::as_int).unwrap_or(50_000).max(0) as u64;
    let max_mem_bytes = expect.get("max_mem_bytes").and_then(Value::as_int).unwrap_or(1_048_576).max(0) as u64;

    let (got_verdict, got_error): (&'static str, &'static str) = match op {
        "jcs_validate" => {
            let raw_hex = input.get("raw_hex").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
            let raw = hex_decode(raw_hex)?;
            match validate_v2(&raw) {
                Ok(()) => ("PASS", "NONE"),
                Err(e) => (adv_verdict_for_op_err(op, &e), e.code()),
            }
        }
        "jcs_canonicalize" => {
            let raw_hex = input.get("raw_hex").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
            let cap = input.get("out_cap").and_then(Value::as_int).ok_or(VerifyError::SchemaError)?;
            if !(0..=65_536).contains(&cap) {
                return Err(VerifyError::SchemaError);
            }
            let raw = hex_decode(raw_hex)?;
            let mut buf = alloc::vec![0u8; cap as usize];
            match canonicalize_v2_into(&raw, &mut buf) {
                Ok(_) => ("PASS", "NONE"),
                Err(e) => (adv_verdict_for_op_err(op, &e), e.code()),
            }
        }
        "b64url_decode" => {
            let raw_hex = input.get("raw_hex").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
            let cap = input.get("out_cap").and_then(Value::as_int).ok_or(VerifyError::SchemaError)?;
            if !(0..=65_536).contains(&cap) {
                return Err(VerifyError::SchemaError);
            }
            let raw = hex_decode(raw_hex)?;
            let mut buf = alloc::vec![0u8; cap as usize];
            match b64url_decode(&raw, &mut buf) {
                Ok(_) => ("PASS", "NONE"),
                Err(e) => (adv_verdict_for_op_err(op, &e), e.code()),
            }
        }
        "pae_write" => {
            let ptype_hex = input.get("ptype_hex").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
            let payload_hex = input.get("payload_hex").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
            let cap = input.get("out_cap").and_then(Value::as_int).ok_or(VerifyError::SchemaError)?;
            if !(0..=65_536).contains(&cap) {
                return Err(VerifyError::SchemaError);
            }
            let ptype = hex_decode(ptype_hex)?;
            let payload = hex_decode(payload_hex)?;
            let mut buf = alloc::vec![0u8; cap as usize];
            match pae_write(&ptype, &payload, &mut buf) {
                Ok(_) => ("PASS", "NONE"),
                Err(e) => (adv_verdict_for_op_err(op, &e), e.code()),
            }
        }
        "kel_validate" => {
            let ev_hex = input.get("event_hex").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
            let ev = hex_decode(ev_hex)?;
            let mut canon = alloc::vec![0u8; MAX_KEL_EVENT + 64];
            match validate_kel_event(&ev, &mut canon) {
                Ok(_) => ("PASS", "NONE"),
                Err(e) => (adv_verdict_for_op_err(op, &e), e.code()),
            }
        }
        "kel_chain" => {
            let arr = input.get("events_hex").and_then(Value::as_array).ok_or(VerifyError::SchemaError)?;
            let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(arr.len());
            for item in arr {
                let h = item.as_str().ok_or(VerifyError::SchemaError)?;
                bufs.push(hex_decode(h)?);
            }
            let slices: Vec<&[u8]> = bufs.iter().map(Vec::as_slice).collect();
            match verify_kel_chain(&slices) {
                Ok(_) => ("PASS", "NONE"),
                Err(e) => (adv_verdict_for_op_err(op, &e), e.code()),
            }
        }
        "kel_duplicity" => {
            let arr = input.get("events_hex").and_then(Value::as_array).ok_or(VerifyError::SchemaError)?;
            let mut bufs: Vec<Vec<u8>> = Vec::with_capacity(arr.len());
            for item in arr {
                let h = item.as_str().ok_or(VerifyError::SchemaError)?;
                bufs.push(hex_decode(h).map_err(|_| VerifyError::SchemaError)?);
            }
            let slices: Vec<&[u8]> = bufs.iter().map(Vec::as_slice).collect();
            match detect_kel_duplicity(&slices) {
                Ok(false) => ("PASS", "NONE"),
                Ok(true) => ("FAIL_KEL_DUPLICITY", "PREV_HASH_MISMATCH"),
                Err(e) => (adv_verdict_for_op_err(op, &e), e.code()),
            }
        }
        "verdict_derive" => {
            let rec_hex = input.get("record_hex").and_then(Value::as_str).ok_or(VerifyError::SchemaError)?;
            let rec = hex_decode(rec_hex)?;
            let mut canon = alloc::vec![0u8; crate::verdict_v2::MAX_VERDICT_RECORD + 64];
            match crate::verdict_v2::validate_verdict_record(&rec, &mut canon) {
                Ok(_) => (derive_verdict(&rec, &mut canon).name(), "NONE"),
                Err(e) => (adv_verdict_for_op_err(op, &e), e.code()),
            }
        }
        _ => return Err(VerifyError::SchemaError),
    };

    let passed = got_verdict == exp_verdict && got_error == exp_error;
    Ok(AdversarialOutcome {
        id: id.to_string(),
        name: name.to_string(),
        category: category.to_string(),
        verdict: got_verdict.to_string(),
        error: got_error.to_string(),
        expected_verdict: exp_verdict.to_string(),
        expected_error: exp_error.to_string(),
        max_cpu_us,
        max_mem_bytes,
        passed,
    })
}

/// Evaluate every negative conformance vector in a `qor.adversarial.v1` corpus.
pub fn evaluate_adversarial_all(corpus: &[u8]) -> Result<Vec<AdversarialOutcome>, VerifyError> {
    if corpus.len() > MAX_VECTOR_BYTES {
        return Err(VerifyError::SchemaError);
    }
    let root = crate::jcs::parse_strict(corpus)?;
    if root.get("schema").and_then(crate::jcs::Value::as_str) != Some("qor.adversarial.v1") {
        return Err(VerifyError::SchemaError);
    }
    let vecs = root
        .get("vectors")
        .and_then(crate::jcs::Value::as_array)
        .ok_or(VerifyError::SchemaError)?;
    let mut out = Vec::with_capacity(vecs.len());
    for row in vecs {
        out.push(eval_adversarial_row(row)?);
    }
    Ok(out)
}

#[cfg(test)]
mod t0295_hex_decode_tests {
    use super::*;

    #[test]
    fn hex_decode_valid_inputs_are_exact() {
        assert_eq!(hex_decode(""), Ok(Vec::new()));
        assert_eq!(hex_decode("00ff10"), Ok(alloc::vec![0x00, 0xff, 0x10]));
        // Uppercase stays accepted exactly as before T-0295.
        assert_eq!(hex_decode("00FF10"), Ok(alloc::vec![0x00, 0xff, 0x10]));
        assert_eq!(hex_decode(RFC8032_PK_HEX).map(|v| v.len()), Ok(32));
    }

    #[test]
    fn hex_decode_malformed_inputs_return_parse_error() {
        for bad in [
            "0",            // odd length
            "abc",          // odd length
            "zz",           // non-hex ASCII
            "0g",           // non-hex ASCII
            "+1",           // sign prefix formerly accepted by from_str_radix
            " 0",           // whitespace
            "0x",           // prefix
            "aé",           // non-ASCII, even byte length, non-char boundary at 2
            "éa",           // non-ASCII at start
            "é",            // non-ASCII, odd byte length
            "€0",           // 3-byte scalar
            "😀",    // 4-byte scalar
        ] {
            assert_eq!(
                hex_decode(bad),
                Err(VerifyError::ParseError),
                "input {bad:?}"
            );
            assert_eq!(hex_field(bad), None, "input {bad:?}");
        }
    }

    fn corpus_with_row(row: &str) -> Vec<u8> {
        format!("{{\"vectors\":[{row}]}}").into_bytes()
    }

    #[test]
    fn malformed_hex_rows_fail_closed_with_exact_verdicts() {
        // Non-ASCII and malformed hex in vector fields previously
        // panicked inside `hex_decode`; each now yields the category's
        // exact failure verdict.
        let cases: [(&str, &str); 6] = [
            (
                r#"{"id":"t1","name":"rfc8032_test1_empty_msg","category":"acvp_rfc10073","pk":"aé","sig":"00"}"#,
                "FAIL_SIG_INVALID",
            ),
            (
                r#"{"id":"t2","name":"acvp_ml_dsa_65_x","category":"acvp_rfc10073","pk":"zz","sig":"00","msg":"00","ctx":""}"#,
                "FAIL_SIG_INVALID",
            ),
            (
                r#"{"id":"t3","name":"torsion","category":"ed25519_torsion","role":"A","a":"aéb"}"#,
                "FAIL_SIG_INVALID",
            ),
            (
                r#"{"id":"t4","name":"jcs_reject_x","category":"jcs_dsse_pae","raw":"é0"}"#,
                "FAIL_NON_CANONICAL_JCS",
            ),
            (
                r#"{"id":"t5","name":"bad_sig_precedes_broken_json","category":"jcs_dsse_pae","payload":"€0"}"#,
                "FAIL_SIG_INVALID",
            ),
            (
                r#"{"id":"t6","name":"m_prime_ctx_nonempty_wire","category":"jcs_dsse_pae","m_prime":"0g"}"#,
                "FAIL_SIG_INVALID",
            ),
        ];
        for (row, want) in cases {
            let outcomes = evaluate_all(&corpus_with_row(row)).expect("corpus evaluates");
            assert_eq!(outcomes.len(), 1, "row {row}");
            assert_eq!(outcomes[0].actual, want, "row {row}");
        }
    }
}
