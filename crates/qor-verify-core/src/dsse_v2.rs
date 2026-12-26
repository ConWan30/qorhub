//! `qor.dsse.v2` pre-parse: DSSE envelope field extraction, unpadded
//! base64url payload framing, and PAE (Pre-Authentication Encoding)
//! construction — all zero-heap and usable under `--no-default-features`.
//!
//! Ordering contract: `parse_envelope` extracts the outer envelope fields
//! WITHOUT decoding or parsing the inner payload JSON. Callers decode the
//! payload (`b64url_decode`), materialize the PAE (`pae_write`) or digest
//! (`pae_sha256`), and verify signatures (`verify_pae_ed25519`) BEFORE
//! running `jcs_v2::validate_v2` on the decoded payload.
//!
//! PAE(payloadType, payload) =
//!   "DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload
//! where LEN is the base-10 ASCII byte length.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::VerifyError;
use crate::jcs_v2::{self, Scanner};

pub const ENVELOPE_VERSION_V2: &str = "qor.dsse.v2";
pub const PAYLOAD_ENCODING_B64URL: &str = "base64url";
const PAE_TAG: &[u8; 6] = b"DSSEv1";

fn dec_len(mut n: usize) -> usize {
    let mut d = 1;
    while n >= 10 {
        n /= 10;
        d += 1;
    }
    d
}

/// Exact PAE byte length.
pub fn pae_len(payload_type: &[u8], payload: &[u8]) -> usize {
    6 + 1 + dec_len(payload_type.len()) + 1 + payload_type.len()
        + 1
        + dec_len(payload.len())
        + 1
        + payload.len()
}

/// Write DSSE PAE bytes into `out`; returns bytes written.
pub fn pae_write(
    payload_type: &[u8],
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, VerifyError> {
    let need = pae_len(payload_type, payload);
    if out.len() < need { return Err(VerifyError::BufferTooSmall); }
    let mut n = 0usize;
    let mut num = [0u8; 20];
    let mut put = |b: &[u8]| {
        out[n..n + b.len()].copy_from_slice(b);
        n += b.len();
    };
    put(PAE_TAG);
    put(b" ");
    let l = jcs_v2::u64_to_ascii(payload_type.len() as u64, &mut num)?;
    put(&num[..l]);
    put(b" ");
    put(payload_type);
    put(b" ");
    let l = jcs_v2::u64_to_ascii(payload.len() as u64, &mut num)?;
    put(&num[..l]);
    put(b" ");
    put(payload);
    Ok(n)
}

/// Streaming PAE SHA-256 — never materializes the PAE buffer.
pub fn pae_sha256(payload_type: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    let mut num = [0u8; 20];
    h.update(PAE_TAG);
    h.update(b" ");
    if let Ok(l) = jcs_v2::u64_to_ascii(payload_type.len() as u64, &mut num) {
        h.update(&num[..l]);
    }
    h.update(b" ");
    h.update(payload_type);
    h.update(b" ");
    if let Ok(l) = jcs_v2::u64_to_ascii(payload.len() as u64, &mut num) {
        h.update(&num[..l]);
    }
    h.update(b" ");
    h.update(payload);
    h.finalize().into()
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decoded byte length of unpadded base64url input (RFC 4648 §5).
/// Rejects `=` padding, non-alphabet bytes, and `len % 4 == 1`.
pub fn b64url_decoded_len(input: &[u8]) -> Result<usize, VerifyError> {
    if input.iter().any(|&b| b64_val(b).is_none()) {
        return Err(VerifyError::Base64UrlInvalid);
    }
    let rem = input.len() % 4;
    if rem == 1 { return Err(VerifyError::Base64UrlInvalid); }
    Ok(input.len() / 4 * 3 + match rem { 2 => 1, 3 => 2, _ => 0 })
}

/// Decode unpadded base64url into `out`; returns bytes written. Trailing
/// pad bits must be zero (canonical form).
pub fn b64url_decode(input: &[u8], out: &mut [u8]) -> Result<usize, VerifyError> {
    let need = b64url_decoded_len(input)?;
    if out.len() < need { return Err(VerifyError::BufferTooSmall); }
    let mut n = 0usize;
    let (chunks, rem) = input.as_chunks::<4>();
    for c in chunks {
        let v0 = b64_val(c[0]).ok_or(VerifyError::Base64UrlInvalid)? as u32;
        let v1 = b64_val(c[1]).ok_or(VerifyError::Base64UrlInvalid)? as u32;
        let v2 = b64_val(c[2]).ok_or(VerifyError::Base64UrlInvalid)? as u32;
        let v3 = b64_val(c[3]).ok_or(VerifyError::Base64UrlInvalid)? as u32;
        let bits = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out[n] = (bits >> 16) as u8;
        out[n + 1] = (bits >> 8) as u8;
        out[n + 2] = bits as u8;
        n += 3;
    }
    match rem.len() {
        0 => {}
        2 => {
            let v0 = b64_val(rem[0]).ok_or(VerifyError::Base64UrlInvalid)? as u32;
            let v1 = b64_val(rem[1]).ok_or(VerifyError::Base64UrlInvalid)? as u32;
            if v1 & 0x0f != 0 { return Err(VerifyError::Base64UrlInvalid); }
            out[n] = ((v0 << 2) | (v1 >> 4)) as u8;
            n += 1;
        }
        3 => {
            let v0 = b64_val(rem[0]).ok_or(VerifyError::Base64UrlInvalid)? as u32;
            let v1 = b64_val(rem[1]).ok_or(VerifyError::Base64UrlInvalid)? as u32;
            let v2 = b64_val(rem[2]).ok_or(VerifyError::Base64UrlInvalid)? as u32;
            if v2 & 0x03 != 0 { return Err(VerifyError::Base64UrlInvalid); }
            let bits = (v0 << 12) | (v1 << 6) | v2;
            out[n] = (bits >> 10) as u8;
            out[n + 1] = (bits >> 2) as u8;
            n += 2;
        }
        _ => return Err(VerifyError::Base64UrlInvalid),
    }
    Ok(n)
}

/// Outer-envelope fields as borrowed slices; the `payload` inner JSON is
/// never decoded or parsed here.
#[derive(Clone, Copy, Debug)]
pub struct EnvelopeRef<'a> {
    pub payload_type: &'a str,
    pub payload_b64: &'a str,
    /// Raw bytes of the `signatures` array (including the brackets).
    pub signatures: &'a [u8],
}

impl<'a> EnvelopeRef<'a> {
    /// Lazily iterate `signatures` elements.
    pub fn signature_iter(&self) -> SignatureIter<'a> {
        SignatureIter::new(self.signatures)
    }
}

/// One `signatures[]` element as borrowed slices.
#[derive(Clone, Copy, Debug)]
pub struct SignatureRef<'a> {
    pub alg: &'a str,
    pub keyid: &'a str,
    pub sig_b64: &'a str,
}

fn raw_str(raw: &[u8], vs: usize, ve: usize) -> Result<&str, VerifyError> {
    if ve < vs + 2 || raw.get(vs) != Some(&b'"') || raw.get(ve - 1) != Some(&b'"') {
        return Err(VerifyError::SchemaError);
    }
    let body = &raw[vs + 1..ve - 1];
    if body.contains(&b'\\') { return Err(VerifyError::NonCanonicalBytes); }
    core::str::from_utf8(body).map_err(|_| VerifyError::SchemaError)
}

/// Pre-parse a `qor.dsse.v2` envelope: validates the outer JSON as
/// canonical Qor-JCS-v2, requires `envelopeVersion == "qor.dsse.v2"` and
/// `payloadEncoding == "base64url"`, and returns borrowed payload/sig
/// slices. Inner payload JSON is intentionally untouched so signatures can
/// be verified over the PAE before any payload parsing.
pub fn parse_envelope(raw: &[u8]) -> Result<EnvelopeRef<'_>, VerifyError> {
    jcs_v2::validate_v2(raw)?;
    let mut sc = Scanner::new(raw);
    if !sc.object_open()? { return Err(VerifyError::EnvelopeFieldMissing); }
    let mut version = None;
    let mut ptype = None;
    let mut penc = None;
    let mut payload = None;
    let mut sigs = None;
    loop {
        let m = sc.member(0)?;
        let key = &raw[m.key_start..m.key_end];
        if jcs_v2::key_eq_str(key, "envelopeVersion")? {
            version = Some(raw_str(raw, m.val_start, m.val_end)?);
        } else if jcs_v2::key_eq_str(key, "payload")? {
            payload = Some(raw_str(raw, m.val_start, m.val_end)?);
        } else if jcs_v2::key_eq_str(key, "payloadEncoding")? {
            penc = Some(raw_str(raw, m.val_start, m.val_end)?);
        } else if jcs_v2::key_eq_str(key, "payloadType")? {
            ptype = Some(raw_str(raw, m.val_start, m.val_end)?);
        } else if jcs_v2::key_eq_str(key, "signatures")? {
            if raw[m.val_start] != b'[' { return Err(VerifyError::SchemaError); }
            sigs = Some(&raw[m.val_start..m.val_end]);
        }
        if sc.object_end()? { break; }
    }
    let version = version.ok_or(VerifyError::EnvelopeFieldMissing)?;
    if version != ENVELOPE_VERSION_V2 { return Err(VerifyError::EnvelopeVersionInvalid); }
    let penc = penc.ok_or(VerifyError::EnvelopeFieldMissing)?;
    if penc != PAYLOAD_ENCODING_B64URL { return Err(VerifyError::PayloadEncodingInvalid); }
    let payload_type = ptype.ok_or(VerifyError::EnvelopeFieldMissing)?;
    let payload_b64 = payload.ok_or(VerifyError::EnvelopeFieldMissing)?;
    b64url_decoded_len(payload_b64.as_bytes())?;
    let signatures = sigs.ok_or(VerifyError::EnvelopeFieldMissing)?;
    Ok(EnvelopeRef { payload_type, payload_b64, signatures })
}

/// Lazy iterator over the `signatures` array elements; each element must
/// be an object carrying `alg`, `keyid`, and `sig` string fields.
pub struct SignatureIter<'a> {
    sc: Scanner<'a>,
    done: bool,
}

impl<'a> SignatureIter<'a> {
    fn new(array: &'a [u8]) -> Self {
        let mut sc = Scanner::new(array);
        sc.bump_open_array();
        Self { sc, done: false }
    }
}

impl<'a> Iterator for SignatureIter<'a> {
    type Item = Result<SignatureRef<'a>, VerifyError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done { return None; }
        match self.next_inner() {
            Ok(Some(s)) => Some(Ok(s)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl<'a> SignatureIter<'a> {
    fn next_inner(&mut self) -> Result<Option<SignatureRef<'a>>, VerifyError> {
        self.sc.ws()?;
        if self.sc.peek_byte() == Some(b']') {
            self.sc.bump_byte();
            return Ok(None);
        }
        if !self.sc.object_open()? { return Err(VerifyError::SchemaError); }
        let mut alg = None;
        let mut keyid = None;
        let mut sig = None;
        loop {
            let m = self.sc.member(0)?;
            let key = &self.sc.raw[m.key_start..m.key_end];
            if jcs_v2::key_eq_str(key, "alg")? {
                alg = Some(raw_str(self.sc.raw, m.val_start, m.val_end)?);
            } else if jcs_v2::key_eq_str(key, "keyid")? {
                keyid = Some(raw_str(self.sc.raw, m.val_start, m.val_end)?);
            } else if jcs_v2::key_eq_str(key, "sig")? {
                sig = Some(raw_str(self.sc.raw, m.val_start, m.val_end)?);
            }
            if self.sc.object_end()? { break; }
        }
        let out = SignatureRef {
            alg: alg.ok_or(VerifyError::EnvelopeFieldMissing)?,
            keyid: keyid.ok_or(VerifyError::EnvelopeFieldMissing)?,
            sig_b64: sig.ok_or(VerifyError::EnvelopeFieldMissing)?,
        };
        self.sc.ws()?;
        match self.sc.peek_byte() {
            Some(b',') => self.sc.bump_byte(),
            Some(b']') => {
                self.sc.bump_byte();
                self.done = true;
            }
            _ => return Err(VerifyError::SchemaError),
        }
        Ok(Some(out))
    }
}

/// Ed25519 verification over caller-materialized PAE bytes. The caller is
/// expected to have produced `pae` via `pae_write` before parsing the
/// payload JSON.
pub fn verify_pae_ed25519(
    pubkey: &[u8; 32],
    pae: &[u8],
    sig: &[u8; 64],
) -> Result<(), VerifyError> {
    let key = VerifyingKey::from_bytes(pubkey).map_err(|_| VerifyError::BadKeyId)?;
    let signature = Signature::from_bytes(sig);
    key.verify_strict(pae, &signature).map_err(|_| VerifyError::BadSignature)
}

/// Canonical DSSE payloadType for `qor.lounge.inbox.v1` outbox envelopes.
pub const LOUNGE_INBOX_PAYLOAD_TYPE: &str = "application/vnd.qorhub.lounge.inbox.v1+json";
/// Schema identifier inside `qor.lounge.inbox.v1` outbox payloads.
pub const LOUNGE_INBOX_SCHEMA: &str = "qor.lounge.inbox.v1";
/// Genesis `prev_pae_sha256` link value (32 zero bytes / 64 zero hex chars).
pub const GENESIS_PREV_PAE_SHA256: [u8; 32] = [0u8; 32];

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Parse a quoted 64-lowercase-hex JSON string (`"<64 hex>"`) into 32 bytes.
pub fn parse_hex_sha256_field(raw_json_value: &[u8]) -> Result<[u8; 32], VerifyError> {
    if raw_json_value.len() != 66
        || raw_json_value[0] != b'"'
        || raw_json_value[65] != b'"'
    {
        return Err(VerifyError::SchemaError);
    }
    let body = &raw_json_value[1..65];
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(body[2 * i]).ok_or(VerifyError::SchemaError)?;
        let lo = hex_nibble(body[2 * i + 1]).ok_or(VerifyError::SchemaError)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Extract optional `prev_pae_sha256` from a canonical Qor-JCS-v2 payload.
/// Absent returns `Ok(None)` so legacy non-outbox `qor.dsse.v2` payloads
/// stay valid; explicit `null` or malformed hex returns `SchemaError`.
pub fn extract_prev_pae_sha256(payload: &[u8]) -> Result<Option<[u8; 32]>, VerifyError> {
    match jcs_v2::find_field_v2(payload, "prev_pae_sha256")? {
        jcs_v2::FieldStatus::Absent => Ok(None),
        jcs_v2::FieldStatus::Null => Err(VerifyError::SchemaError),
        jcs_v2::FieldStatus::Present(v) => Ok(Some(parse_hex_sha256_field(v)?)),
    }
}

/// Check one `prev_pae_sha256` link in an outbox chain and return the
/// current envelope's canonical `SHA-256(PAE)` link key (`pae_sha256`,
/// never raw signature bytes).
///
/// - When `expected_prev_pae` is `None` (genesis): `prev_pae_sha256`
///   must be either absent or `GENESIS_PREV_PAE_SHA256` (32 zero bytes).
/// - When `expected_prev_pae` is `Some(want)`: `prev_pae_sha256` must
///   be present and equal to `want`, else `PrevHashMismatch`.
pub fn verify_prev_pae_chain_link(
    payload_type: &[u8],
    payload: &[u8],
    expected_prev_pae: Option<&[u8; 32]>,
) -> Result<[u8; 32], VerifyError> {
    let prev = extract_prev_pae_sha256(payload)?;
    match expected_prev_pae {
        None => {
            if let Some(p) = prev {
                if p != GENESIS_PREV_PAE_SHA256 {
                    return Err(VerifyError::PrevHashMismatch);
                }
            }
        }
        Some(want) => {
            if prev.as_ref() != Some(want) {
                return Err(VerifyError::PrevHashMismatch);
            }
        }
    }
    Ok(pae_sha256(payload_type, payload))
}

/// Check an ordered sequence of `(payload_type, canonical_payload)`
/// pairs linked by `prev_pae_sha256 = pae_sha256(prev)` and return the
/// tip envelope's `SHA-256(PAE)` digest.
pub fn verify_pae_chain(envelopes: &[(&[u8], &[u8])]) -> Result<[u8; 32], VerifyError> {
    if envelopes.is_empty() {
        return Err(VerifyError::SchemaError);
    }
    let mut prev: Option<[u8; 32]> = None;
    let mut tip = [0u8; 32];
    for &(ptype, payload) in envelopes {
        tip = verify_prev_pae_chain_link(ptype, payload, prev.as_ref())?;
        prev = Some(tip);
    }
    Ok(tip)
}
