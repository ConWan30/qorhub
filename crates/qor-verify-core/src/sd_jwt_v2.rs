//! RFC 9901 SD-JWT selective disclosure — QorHub v2 Standard §6.2 Tier 1.
//!
//! The issuer JWS is checked with the existing [`crate::pq`] verifier; no
//! new signature math lives here. Only the RFC 9964 `ML-DSA-65` and
//! RFC 10073 composite `ML-DSA-65-Ed25519` JWS `alg` values are accepted,
//! and the header value must equal the caller-pinned algorithm, so a
//! classical or `none` downgrade fails closed with an exact code.
//!
//! Disclosure processing follows RFC 9901: each disclosure digest is the
//! base64url SHA-256 of the ASCII disclosure segment, matched against
//! `_sd` arrays (nested objects and `{"...": digest}` array elements
//! included). Duplicate digests, multiply-referenced digests, wrong-arity
//! disclosures, claim collisions, and unreferenced disclosures reject.
//! Unmatched `_sd` digests are undisclosed claims or decoys and are
//! removed; undisclosed claims are never reconstructed.
//!
//! Honest limit (Standard §6.2): SD-JWT gives selective disclosure, not
//! cross-presentation unlinkability.
//!
//! Profile choices, fail closed: issuer `typ` if present must be
//! `sd+jwt`; key-binding `typ` is required and must be `kb+jwt`
//! (RFC 9901); any `crit` header rejects; `_sd_alg` if present must be
//! `sha-256`; JSON numbers must satisfy the kernel strict parser
//! (integers only, no duplicate keys). A key-binding JWT without caller
//! expectations rejects, and expectations without a key-binding JWT
//! reject. When key binding is required, the issuer payload `cnf`
//! confirmation claim must be exactly `{"kid": "<holder identifier>"}`
//! and the identifier must equal the caller-resolved `holder_kid`, so
//! the issuer-authorized holder is bound to the caller's trusted key
//! resolution before key binding is declared checked. A missing `cnf`
//! rejects as `SDJWT_CNF_MISSING`; a null, non-object, extra-member, or
//! malformed-`kid` `cnf` rejects as `SDJWT_CNF_INVALID`; a well-formed
//! `kid` naming a different holder rejects as `SDJWT_CNF_MISMATCH`.
//!
//! The Python stdlib reference `scripts/v2_ref/sd_jwt_v1_ref.py` mirrors
//! these predicates with structural signature handling only; byte-level
//! signature checking happens here.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::alg::AlgorithmId;
use crate::dsse_v2::{b64url_decode, b64url_decoded_len};
use crate::jcs::{parse_strict, Value};
use crate::pq::{sha256_32, verify};

/// Maximum presentation size accepted, in bytes.
pub const MAX_SD_JWT_PRESENTATION_BYTES: usize = 1_048_576;
/// Maximum disclosures accepted in one presentation.
pub const MAX_SD_JWT_DISCLOSURES: usize = 256;
/// Maximum disclosure-processing recursion depth (T-0295): the issuer
/// payload root is depth 0 and every nested object member, array
/// element, or disclosed value adds one level. JSON nesting inside one
/// document is already bounded by the strict parser, but each
/// disclosure is parsed separately, so a chain of up to 256 linked
/// disclosures could otherwise recurse once per link and overflow small
/// (e.g. Wasm 512 KiB) stacks. Exceeding this bound rejects with
/// `SDJWT_DISCLOSURE_INVALID`.
pub const MAX_SD_JWT_DISCLOSURE_DEPTH: usize = 64;
/// Key-binding `iat` may be at most this far ahead of caller `now`.
pub const SD_JWT_KB_IAT_FUTURE_SKEW_SECS: i64 = 60;
/// Success outcome code. Module-scoped on purpose: a checked SD-JWT is
/// not a `qor.verdict.v2` grade and must not borrow one.
pub const SD_JWT_PASS_CODE: &str = "SDJWT_DISCLOSED_CLAIMS_CHECKED";

/// Exact SD-JWT rejection codes, mirrored by the Python reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SdJwtError {
    MalformedPresentation,
    Base64UrlInvalid,
    AlgRejected,
    TypRejected,
    CritUnsupported,
    BadSignature,
    PayloadInvalid,
    SdAlgRejected,
    DisclosureInvalid,
    DuplicateDigest,
    UnreferencedDisclosure,
    ClaimCollision,
    CnfMissing,
    CnfInvalid,
    CnfMismatch,
    KbMissing,
    KbUnexpected,
    KbBadSignature,
    KbSdHashMismatch,
    KbAudMismatch,
    KbNonceMismatch,
    KbIatInvalid,
}

impl SdJwtError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedPresentation => "SDJWT_MALFORMED_PRESENTATION",
            Self::Base64UrlInvalid => "SDJWT_BASE64URL_INVALID",
            Self::AlgRejected => "SDJWT_ALG_REJECTED",
            Self::TypRejected => "SDJWT_TYP_REJECTED",
            Self::CritUnsupported => "SDJWT_CRIT_UNSUPPORTED",
            Self::BadSignature => "SDJWT_BAD_SIGNATURE",
            Self::PayloadInvalid => "SDJWT_PAYLOAD_INVALID",
            Self::SdAlgRejected => "SDJWT_SD_ALG_REJECTED",
            Self::DisclosureInvalid => "SDJWT_DISCLOSURE_INVALID",
            Self::DuplicateDigest => "SDJWT_DUPLICATE_DIGEST",
            Self::UnreferencedDisclosure => "SDJWT_UNREFERENCED_DISCLOSURE",
            Self::ClaimCollision => "SDJWT_CLAIM_COLLISION",
            Self::CnfMissing => "SDJWT_CNF_MISSING",
            Self::CnfInvalid => "SDJWT_CNF_INVALID",
            Self::CnfMismatch => "SDJWT_CNF_MISMATCH",
            Self::KbMissing => "SDJWT_KB_MISSING",
            Self::KbUnexpected => "SDJWT_KB_UNEXPECTED",
            Self::KbBadSignature => "SDJWT_KB_BAD_SIGNATURE",
            Self::KbSdHashMismatch => "SDJWT_KB_SD_HASH_MISMATCH",
            Self::KbAudMismatch => "SDJWT_KB_AUD_MISMATCH",
            Self::KbNonceMismatch => "SDJWT_KB_NONCE_MISMATCH",
            Self::KbIatInvalid => "SDJWT_KB_IAT_INVALID",
        }
    }
}

/// JWS `alg` header value for the two SD-JWT suites, `None` otherwise.
pub const fn sd_jwt_jws_alg(alg: AlgorithmId) -> Option<&'static str> {
    match alg {
        AlgorithmId::MlDsa65 => Some("ML-DSA-65"),
        AlgorithmId::MlDsa65Ed25519Rfc10073 => Some("ML-DSA-65-Ed25519"),
        _ => None,
    }
}

fn alg_from_jws_name(name: &str) -> Option<AlgorithmId> {
    match name {
        "ML-DSA-65" => Some(AlgorithmId::MlDsa65),
        "ML-DSA-65-Ed25519" => Some(AlgorithmId::MlDsa65Ed25519Rfc10073),
        _ => None,
    }
}

/// Caller expectations for the optional key-binding JWT.
#[derive(Clone, Copy, Debug)]
pub struct KbExpectations<'a> {
    pub holder_alg: AlgorithmId,
    pub holder_pk: &'a [u8],
    /// Caller-resolved holder identifier; the issuer `cnf.kid` must
    /// equal this value for key binding to be declared checked.
    pub holder_kid: &'a str,
    pub aud: &'a str,
    pub nonce: &'a str,
    pub now: i64,
    pub max_age_secs: i64,
}

/// Caller-pinned issuer key plus optional key-binding expectations.
#[derive(Clone, Copy, Debug)]
pub struct SdJwtExpectations<'a> {
    pub issuer_alg: AlgorithmId,
    pub issuer_pk: &'a [u8],
    pub kb: Option<KbExpectations<'a>>,
}

/// Processed (selectively disclosed) claim set plus graded outcome data.
#[derive(Clone, Debug, PartialEq)]
pub struct SdJwtOutcome {
    pub claims: Value,
    pub disclosed: usize,
    pub kb_checked: bool,
}

impl SdJwtOutcome {
    pub const fn code(&self) -> &'static str {
        SD_JWT_PASS_CODE
    }
}

fn b64url_encode(raw: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(raw.len().div_ceil(3) * 4);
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

fn b64url_decode_vec(segment: &str) -> Result<Vec<u8>, SdJwtError> {
    let need = b64url_decoded_len(segment.as_bytes())
        .map_err(|_| SdJwtError::Base64UrlInvalid)?;
    let mut out = alloc::vec![0u8; need];
    let written = b64url_decode(segment.as_bytes(), &mut out)
        .map_err(|_| SdJwtError::Base64UrlInvalid)?;
    out.truncate(written);
    Ok(out)
}

struct ParsedJwt {
    header: Value,
    payload: Value,
    signature: Vec<u8>,
    signing_input: String,
}

fn parse_jwt(segment: &str) -> Result<ParsedJwt, SdJwtError> {
    let mut parts = segment.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(SdJwtError::MalformedPresentation);
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(SdJwtError::MalformedPresentation);
    }
    let header_raw = b64url_decode_vec(header_b64)?;
    let payload_raw = b64url_decode_vec(payload_b64)?;
    let signature = b64url_decode_vec(sig_b64)?;
    let header = parse_strict(&header_raw)
        .map_err(|_| SdJwtError::MalformedPresentation)?;
    if !matches!(header, Value::Object(_)) {
        return Err(SdJwtError::MalformedPresentation);
    }
    let payload =
        parse_strict(&payload_raw).map_err(|_| SdJwtError::PayloadInvalid)?;
    if !matches!(payload, Value::Object(_)) {
        return Err(SdJwtError::PayloadInvalid);
    }
    let mut signing_input = String::with_capacity(header_b64.len() + 1 + payload_b64.len());
    signing_input.push_str(header_b64);
    signing_input.push('.');
    signing_input.push_str(payload_b64);
    Ok(ParsedJwt {
        header,
        payload,
        signature,
        signing_input,
    })
}

fn check_header(
    header: &Value,
    pinned_alg: AlgorithmId,
    expected_typ: &str,
    typ_required: bool,
) -> Result<(), SdJwtError> {
    if header.get("crit").is_some() {
        return Err(SdJwtError::CritUnsupported);
    }
    let alg_ok = header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(alg_from_jws_name)
        == Some(pinned_alg);
    if !alg_ok {
        return Err(SdJwtError::AlgRejected);
    }
    match header.get("typ") {
        Some(typ) if typ.as_str() == Some(expected_typ) => {}
        Some(_) => return Err(SdJwtError::TypRejected),
        None if typ_required => return Err(SdJwtError::TypRejected),
        None => {}
    }
    Ok(())
}

/// Validate the issuer `cnf` confirmation claim and bind it to the
/// caller-resolved holder identifier. The profile admits exactly
/// `{"kid": "<non-empty string>"}`; every other shape fails closed.
fn check_cnf(payload: &Value, holder_kid: &str) -> Result<(), SdJwtError> {
    let Some(cnf) = payload.get("cnf") else {
        return Err(SdJwtError::CnfMissing);
    };
    let Value::Object(rows) = cnf else {
        return Err(SdJwtError::CnfInvalid);
    };
    if rows.len() != 1 || rows[0].0 != "kid" {
        return Err(SdJwtError::CnfInvalid);
    }
    let Some(kid) = rows[0].1.as_str() else {
        return Err(SdJwtError::CnfInvalid);
    };
    if kid.is_empty() {
        return Err(SdJwtError::CnfInvalid);
    }
    if kid != holder_kid {
        return Err(SdJwtError::CnfMismatch);
    }
    Ok(())
}

struct Disclosure {
    digest: String,
    name: Option<String>,
    value: Value,
}

fn parse_disclosure(segment: &str) -> Result<Disclosure, SdJwtError> {
    let raw = b64url_decode_vec(segment)?;
    let value =
        parse_strict(&raw).map_err(|_| SdJwtError::DisclosureInvalid)?;
    let Value::Array(items) = value else {
        return Err(SdJwtError::DisclosureInvalid);
    };
    if items.len() != 2 && items.len() != 3 {
        return Err(SdJwtError::DisclosureInvalid);
    }
    match items[0].as_str() {
        Some(salt) if !salt.is_empty() => {}
        _ => return Err(SdJwtError::DisclosureInvalid),
    }
    let (name, claim_value) = if items.len() == 3 {
        let name = match items[1].as_str() {
            Some(name) if !name.is_empty() && name != "_sd" && name != "..." => {
                name.to_string()
            }
            _ => return Err(SdJwtError::DisclosureInvalid),
        };
        (Some(name), items[2].clone())
    } else {
        (None, items[1].clone())
    };
    let digest = b64url_encode(&sha256_32(segment.as_bytes()));
    Ok(Disclosure {
        digest,
        name,
        value: claim_value,
    })
}

fn find_disclosure<'a>(disclosures: &'a [Disclosure], digest: &str) -> Option<&'a Disclosure> {
    disclosures.iter().find(|d| d.digest == digest)
}

fn process(
    node: &Value,
    disclosures: &[Disclosure],
    referenced: &mut Vec<String>,
    seen_digests: &mut BTreeSet<String>,
    depth: usize,
) -> Result<Value, SdJwtError> {
    if depth > MAX_SD_JWT_DISCLOSURE_DEPTH {
        return Err(SdJwtError::DisclosureInvalid);
    }
    match node {
        Value::Object(rows) => {
            let sd_digests: Vec<String> = match node.get("_sd") {
                None => Vec::new(),
                Some(Value::Array(items)) => {
                    let mut digests = Vec::with_capacity(items.len());
                    for item in items {
                        match item.as_str() {
                            Some(digest) => digests.push(digest.to_string()),
                            None => return Err(SdJwtError::PayloadInvalid),
                        }
                    }
                    digests
                }
                Some(_) => return Err(SdJwtError::PayloadInvalid),
            };
            let mut out: Vec<(String, Value)> = Vec::new();
            for (key, value) in rows {
                if key == "_sd" || key == "_sd_alg" {
                    continue;
                }
                let processed =
                    process(value, disclosures, referenced, seen_digests, depth + 1)?;
                out.push((key.clone(), processed));
            }
            for digest in &sd_digests {
                if !seen_digests.insert(digest.clone()) {
                    return Err(SdJwtError::DuplicateDigest);
                }
                let Some(disclosure) = find_disclosure(disclosures, digest) else {
                    continue; // undisclosed claim or decoy digest
                };
                let Some(name) = &disclosure.name else {
                    return Err(SdJwtError::DisclosureInvalid);
                };
                if out.iter().any(|(key, _)| key == name) {
                    return Err(SdJwtError::ClaimCollision);
                }
                referenced.push(digest.clone());
                let processed = process(
                    &disclosure.value,
                    disclosures,
                    referenced,
                    seen_digests,
                    depth + 1,
                )?;
                out.push((name.clone(), processed));
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            let mut out = Vec::new();
            for element in items {
                let array_digest = match element {
                    Value::Object(rows) if rows.len() == 1 && rows[0].0 == "..." => {
                        match rows[0].1.as_str() {
                            Some(digest) => Some(digest.to_string()),
                            None => return Err(SdJwtError::PayloadInvalid),
                        }
                    }
                    _ => None,
                };
                match array_digest {
                    Some(digest) => {
                        if !seen_digests.insert(digest.clone()) {
                            return Err(SdJwtError::DuplicateDigest);
                        }
                        let Some(disclosure) = find_disclosure(disclosures, &digest)
                        else {
                            continue; // undisclosed array element: removed
                        };
                        if disclosure.name.is_some() {
                            return Err(SdJwtError::DisclosureInvalid);
                        }
                        referenced.push(digest);
                        let processed = process(
                            &disclosure.value,
                            disclosures,
                            referenced,
                            seen_digests,
                            depth + 1,
                        )?;
                        out.push(processed);
                    }
                    None => {
                        out.push(process(
                            element,
                            disclosures,
                            referenced,
                            seen_digests,
                            depth + 1,
                        )?);
                    }
                }
            }
            Ok(Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

fn check_kb(
    presentation: &str,
    kb_segment: &str,
    expectations: &KbExpectations<'_>,
) -> Result<(), SdJwtError> {
    let kb = parse_jwt(kb_segment)?;
    check_header(&kb.header, expectations.holder_alg, "kb+jwt", true)?;
    if expectations.holder_pk.len() != expectations.holder_alg.pk_len() {
        return Err(SdJwtError::AlgRejected);
    }
    verify(
        expectations.holder_alg,
        expectations.holder_pk,
        kb.signing_input.as_bytes(),
        b"",
        &kb.signature,
    )
    .map_err(|_| SdJwtError::KbBadSignature)?;

    let prefix = &presentation[..presentation.len() - kb_segment.len()];
    let expected_sd_hash = b64url_encode(&sha256_32(prefix.as_bytes()));
    if kb.payload.get("sd_hash").and_then(Value::as_str) != Some(expected_sd_hash.as_str()) {
        return Err(SdJwtError::KbSdHashMismatch);
    }
    let aud_ok = match kb.payload.get("aud") {
        Some(Value::String(aud)) => aud == expectations.aud,
        Some(Value::Array(items)) => {
            items.iter().any(|item| item.as_str() == Some(expectations.aud))
        }
        _ => false,
    };
    if !aud_ok {
        return Err(SdJwtError::KbAudMismatch);
    }
    if kb.payload.get("nonce").and_then(Value::as_str) != Some(expectations.nonce) {
        return Err(SdJwtError::KbNonceMismatch);
    }
    let Some(iat) = kb.payload.get("iat").and_then(Value::as_int) else {
        return Err(SdJwtError::KbIatInvalid);
    };
    if iat > expectations.now.saturating_add(SD_JWT_KB_IAT_FUTURE_SKEW_SECS)
        || expectations.now.saturating_sub(iat) > expectations.max_age_secs
    {
        return Err(SdJwtError::KbIatInvalid);
    }
    Ok(())
}

/// Check one RFC 9901 SD-JWT presentation against caller-pinned keys.
///
/// Returns only the processed (selectively disclosed) claim set; see the
/// module docs for the profile and the unlinkability limit.
pub fn verify_sd_jwt_v2(
    presentation: &str,
    expectations: &SdJwtExpectations<'_>,
) -> Result<SdJwtOutcome, SdJwtError> {
    if presentation.is_empty() || presentation.len() > MAX_SD_JWT_PRESENTATION_BYTES {
        return Err(SdJwtError::MalformedPresentation);
    }
    let mut segments: Vec<&str> = presentation.split('~').collect();
    let issuer_segment = segments.remove(0);
    let mut kb_segment: Option<&str> = None;
    if let Some(last) = segments.last() {
        if last.contains('.') {
            kb_segment = segments.pop();
        } else if last.is_empty() {
            segments.pop(); // trailing separator, no key-binding JWT
        }
    }
    if segments.iter().any(|segment| segment.is_empty())
        || segments.len() > MAX_SD_JWT_DISCLOSURES
    {
        return Err(SdJwtError::MalformedPresentation);
    }
    match (kb_segment, &expectations.kb) {
        (Some(_), None) => return Err(SdJwtError::KbUnexpected),
        (None, Some(_)) => return Err(SdJwtError::KbMissing),
        _ => {}
    }

    let issuer = parse_jwt(issuer_segment)?;
    check_header(&issuer.header, expectations.issuer_alg, "sd+jwt", false)?;
    if expectations.issuer_pk.len() != expectations.issuer_alg.pk_len() {
        return Err(SdJwtError::AlgRejected);
    }
    verify(
        expectations.issuer_alg,
        expectations.issuer_pk,
        issuer.signing_input.as_bytes(),
        b"",
        &issuer.signature,
    )
    .map_err(|_| SdJwtError::BadSignature)?;

    if let Some(sd_alg) = issuer.payload.get("_sd_alg") {
        if sd_alg.as_str() != Some("sha-256") {
            return Err(SdJwtError::SdAlgRejected);
        }
    }
    if let Some(kb) = &expectations.kb {
        check_cnf(&issuer.payload, kb.holder_kid)?;
    }

    let mut disclosures: Vec<Disclosure> = Vec::with_capacity(segments.len());
    for segment in &segments {
        let disclosure = parse_disclosure(segment)?;
        if disclosures.iter().any(|d| d.digest == disclosure.digest) {
            return Err(SdJwtError::DuplicateDigest);
        }
        disclosures.push(disclosure);
    }

    let mut referenced: Vec<String> = Vec::new();
    // Seen `_sd` / array-element digests (T-0295): O(log D) membership
    // instead of the former linear `Vec` scan.
    let mut seen_digests: BTreeSet<String> = BTreeSet::new();
    let claims = process(
        &issuer.payload,
        &disclosures,
        &mut referenced,
        &mut seen_digests,
        0,
    )?;
    if referenced.len() != disclosures.len() {
        return Err(SdJwtError::UnreferencedDisclosure);
    }

    let mut kb_checked = false;
    if let (Some(segment), Some(kb_expectations)) = (kb_segment, &expectations.kb) {
        check_kb(presentation, segment, kb_expectations)?;
        kb_checked = true;
    }

    Ok(SdJwtOutcome {
        claims,
        disclosed: referenced.len(),
        kb_checked,
    })
}
