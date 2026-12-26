//! `qor.anchor.v2` — offline Layer-3 dual-rail anchor verifier
//! (QorHub v2 Standard §4.1–4.2).
//!
//! Implements, with zero network I/O, the semantics pinned by the
//! T-0272 conformance corpus (`docs/specs/v2/vectors/anchor_v2_vectors.json`)
//! and `scripts/v2_ref/anchor_v2_ref.py`:
//!
//! - C2SP `tlog-checkpoint` (3-line LF body) + `tlog-cosignature v1.1.0`
//!   witness cosignatures (`0x06` ML-DSA-44, 2428 B body; `0x04` Ed25519,
//!   72 B body) with `key_id = SHA-256(name || 0x0A || sig_type || pk)[:4]`
//!   and real signature verification over the spec's signed-message
//!   encodings (`CosignedSubtree` for ML-DSA-44, `cosignature/v1` text
//!   block for Ed25519).
//! - RFC 9995 §4 COSE Hash Envelope header validation; the `unprotected`
//!   label set is closed strictly to `{394}` (T-0272 review SHOULD —
//!   the schema is normative, not just the `258..260` prohibition).
//! - RFC 9942 COSE Receipt (`395` vds protected, `396` vdp unprotected
//!   `{-1: [tree_size, leaf_index, inclusion_path]}`, detached `nil`
//!   payload).
//! - `qor.anchor_policy.v2` quorum evaluation (`RailA`, `RailB`,
//!   `RailA && RailB`) with split-view / equivocation rejection and
//!   `min_c2sp_cosignatures` enforced on EVERY checkpoint (T-0272
//!   review SHOULD — a quorum on the last checkpoint alone cannot
//!   carry a weak tail).
//! - `AnchorReceipt` trait: the uniform evidence contract consumed by
//!   `verdict_v2::grade_chain_anchored` for evidence-gated
//!   `VERIFIED_ANCHORED_PQ` (T-0258 SHOULD).
//!
//! Alloc-gated: compiled only under `feature = "alloc"` so the
//! `no_alloc` `qor-verify-rv64im` profile is unaffected.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use alloc::string::ToString;

use crate::alg::AlgorithmId;
use crate::error::VerifyError;
use crate::jcs::{decode_hex, Value};
use crate::pq::{self, sha256_32};
use crate::verdict_v2::AnchorOutcome;

// --- C2SP tlog-checkpoint / tlog-cosignature v1.1.0 -------------------

/// C2SP cosignature type `0x04` (Ed25519, RFC 8032).
pub const SIG_TYPE_ED25519: u8 = 0x04;
/// C2SP cosignature type `0x06` (ML-DSA-44, FIPS 204).
pub const SIG_TYPE_MLDSA44: u8 = 0x06;

/// Checkpoint cosignature body length: 8-byte big-endian POSIX
/// timestamp || signature (72 B Ed25519 / 2428 B ML-DSA-44).
pub const fn cosig_body_len(sig_type: u8) -> Option<usize> {
    match sig_type {
        SIG_TYPE_ED25519 => Some(72),
        SIG_TYPE_MLDSA44 => Some(2428),
        _ => None,
    }
}

/// Public-key length pinned to each cosignature type (32 B / 1312 B).
pub const fn cosig_pk_len(sig_type: u8) -> Option<usize> {
    match sig_type {
        SIG_TYPE_ED25519 => Some(32),
        SIG_TYPE_MLDSA44 => Some(1312),
        _ => None,
    }
}

const EM_DASH: char = '\u{2014}';

/// C2SP `key_id = SHA-256(name || 0x0A || sig_type || pk)[:4]`.
pub fn compute_key_id(
    key_name: &str,
    sig_type: u8,
    public_key: &[u8],
) -> Result<[u8; 4], VerifyError> {
    if cosig_pk_len(sig_type).ok_or(VerifyError::SchemaError)? != public_key.len() {
        return Err(VerifyError::BadKeyId);
    }
    let mut msg = Vec::with_capacity(key_name.len() + 2 + public_key.len());
    msg.extend_from_slice(key_name.as_bytes());
    msg.push(0x0a);
    msg.push(sig_type);
    msg.extend_from_slice(public_key);
    let d = sha256_32(&msg);
    Ok([d[0], d[1], d[2], d[3]])
}

fn b64_char_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_char(v: u8) -> char {
    match v {
        0..=25 => (b'A' + v) as char,
        26..=51 => (b'a' + v - 26) as char,
        52..=61 => (b'0' + v - 52) as char,
        62 => '+',
        _ => '/',
    }
}

/// Canonical RFC 4648 §4 base64 encode (`=` padding).
pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
            | (*chunk.get(2).unwrap_or(&0) as u32);
        out.push(b64_char((n >> 18) as u8 & 63));
        out.push(b64_char((n >> 12) as u8 & 63));
        out.push(if chunk.len() > 1 { b64_char((n >> 6) as u8 & 63) } else { '=' });
        out.push(if chunk.len() > 2 { b64_char(n as u8 & 63) } else { '=' });
    }
    out
}

/// Strict canonical base64 decode (RFC 4648 §3.5): every trailing zero
/// bit must be zero — the re-encode must reproduce the input exactly.
pub fn b64_decode_strict(text: &str) -> Result<Vec<u8>, VerifyError> {
    let raw = text.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return Err(VerifyError::ParseError);
    }
    let pad = match raw[raw.len() - 2..] {
        [b, b'='] if b != b'=' => 1,
        [_, b'='] => 2,
        _ => 0,
    };
    let body_len = raw.len() - pad;
    let mut out = Vec::with_capacity(body_len / 4 * 3 + 3);
    for (i, &b) in raw.iter().enumerate().take(body_len) {
        let v = b64_char_value(b).ok_or(VerifyError::ParseError)?;
        let (gi, bi) = (i % 4, i / 4);
        match gi {
            0 => out.push(v << 2),
            1 => {
                out[bi * 3] |= v >> 4;
                out.push(v << 4);
            }
            2 => {
                out[bi * 3 + 1] |= v >> 2;
                out.push(v << 6);
            }
            _ => out[bi * 3 + 2] |= v,
        }
    }
    out.truncate(match pad {
        0 => body_len / 4 * 3,
        1 => body_len / 4 * 3 + 2,
        _ => body_len / 4 * 3 + 1,
    });
    if b64_encode(&out) != text {
        return Err(VerifyError::ParseError);
    }
    Ok(out)
}

/// One `— <key_name> <base64(4B key_id || cosig_body)>` signature line.
#[derive(Clone, Debug)]
pub struct CheckpointSig {
    pub key_name: String,
    pub key_id: [u8; 4],
    /// 8-byte big-endian timestamp || signature value.
    pub body: Vec<u8>,
}

/// Parsed C2SP `tlog-checkpoint` (body + signature lines).
#[derive(Clone, Debug)]
pub struct Checkpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    /// The exact signed body: `origin\ntree_size\nroot_b64\n`.
    pub body_text: String,
    /// Root hash encoded as canonical base64 (body line 3 verbatim).
    pub root_b64: String,
    pub signatures: Vec<CheckpointSig>,
    /// Names that supplied a structurally valid cosignature.
    pub cosigned_by: Vec<String>,
}

fn parse_u64_canonical(s: &str) -> Result<u64, VerifyError> {
    let b = s.as_bytes();
    let canonical = !b.is_empty()
        && b.len() <= 20
        && b.iter().all(u8::is_ascii_digit)
        && (b.len() == 1 || b[0] != b'0');
    if !canonical {
        return Err(VerifyError::ParseError);
    }
    s.parse::<u64>().map_err(|_| VerifyError::ParseError)
}

/// C2SP cosigner-name hygiene: 1..=255 UTF-8 bytes, no spaces, no
/// `+`, no control characters (c2sp.org/tlog-cosignature §Cosigners).
fn valid_signer_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .chars()
            .all(|c| c != ' ' && c != '+' && !c.is_control() && !c.is_whitespace())
}

/// Maximum signature lines accepted in one `tlog-checkpoint` (T-0295).
/// The committed anchor corpus carries at most 2 signature lines per
/// checkpoint, far below this cap.
pub const MAX_CHECKPOINT_SIGNATURE_LINES: usize = 1024;

/// Parse a `tlog-checkpoint`: exactly 3 LF body lines
/// (`origin` spaceless, canonical-decimal `tree_size <= u64::MAX`,
/// canonical-b64 32-byte `root_hash`) followed by `>= 1` signature
/// lines. Rejects CR, trailing garbage, and duplicate signer names.
pub fn parse_checkpoint(text: &str) -> Result<Checkpoint, VerifyError> {
    if text.contains('\r') {
        return Err(VerifyError::ParseError);
    }
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    if lines.len() < 4 {
        return Err(VerifyError::ParseError);
    }
    let (origin, size_s, root_b64) = (lines[0], lines[1], lines[2]);
    if origin.is_empty() || origin.contains(' ') {
        return Err(VerifyError::ParseError);
    }
    let tree_size = parse_u64_canonical(size_s)?;
    let root = b64_decode_strict(root_b64)?;
    let root_hash: [u8; 32] = root.try_into().map_err(|_| VerifyError::ParseError)?;
    let sig_lines = &lines[3..];
    if sig_lines.len() > MAX_CHECKPOINT_SIGNATURE_LINES {
        return Err(VerifyError::ParseError);
    }
    let mut signatures = Vec::new();
    // Seen signer names (T-0295): O(log K) duplicate detection per
    // signature line instead of the former linear scan, so a checkpoint
    // with K signature lines costs O(K log K) rather than O(K^2).
    let mut seen_signers: BTreeSet<&str> = BTreeSet::new();
    for line in sig_lines {
        let mut parts = line.split(' ');
        let (Some(dash), Some(name), Some(b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(VerifyError::ParseError);
        };
        if !dash.starts_with(EM_DASH) || dash.len() != EM_DASH.len_utf8() {
            return Err(VerifyError::ParseError);
        }
        if !valid_signer_name(name) {
            return Err(VerifyError::ParseError);
        }
        if !seen_signers.insert(name) {
            return Err(VerifyError::ParseError);
        }
        let blob = b64_decode_strict(b64)?;
        if blob.len() < 5 {
            return Err(VerifyError::ParseError);
        }
        signatures.push(CheckpointSig {
            key_name: String::from(name),
            key_id: [blob[0], blob[1], blob[2], blob[3]],
            body: blob[4..].to_vec(),
        });
    }
    let mut body_text = String::with_capacity(
        origin.len() + size_s.len() + root_b64.len() + 3,
    );
    body_text.push_str(origin);
    body_text.push('\n');
    body_text.push_str(size_s);
    body_text.push('\n');
    body_text.push_str(root_b64);
    body_text.push('\n');
    Ok(Checkpoint {
        origin: String::from(origin),
        tree_size,
        root_hash,
        body_text,
        root_b64: String::from(root_b64),
        signatures,
        cosigned_by: Vec::new(),
    })
}

/// Validate a cosignature body length for `sig_type`; returns the
/// 8-byte big-endian POSIX timestamp it carries.
pub fn check_cosignature(sig_type: u8, body: &[u8]) -> Result<u64, VerifyError> {
    let want = cosig_body_len(sig_type).ok_or(VerifyError::SchemaError)?;
    if body.len() != want {
        return Err(VerifyError::SchemaError);
    }
    let ts: [u8; 8] = body[..8].try_into().map_err(|_| VerifyError::SchemaError)?;
    Ok(u64::from_be_bytes(ts))
}

/// A statically trusted cosigner entry from `qor.anchor_policy.v2`
/// (`trusted_c2sp_witnesses[]`, key_id already cross-checked at parse).
#[derive(Clone, Debug)]
pub struct TrustedWitness {
    pub key_name: String,
    pub sig_type: u8,
    pub public_key: Vec<u8>,
}

/// Structural witness verification (T-0272 corpus contract): every
/// signature line must name a trusted cosigner whose recomputed
/// `key_id` matches the blob prefix, and carry an exact-length
/// cosignature body. Signature *bytes* are opaque here — real
/// cryptographic verification is `verify_checkpoint_signature`.
pub fn verify_checkpoint_witnesses(
    text: &str,
    witnesses: &[TrustedWitness],
) -> Result<Checkpoint, VerifyError> {
    let mut cp = parse_checkpoint(text)?;
    for w in witnesses {
        if !valid_signer_name(&w.key_name)
            || cosig_pk_len(w.sig_type) != Some(w.public_key.len())
        {
            return Err(VerifyError::SchemaError);
        }
    }
    let mut seen: Vec<&str> = Vec::with_capacity(witnesses.len());
    for w in witnesses {
        if seen.contains(&w.key_name.as_str()) {
            return Err(VerifyError::SchemaError);
        }
        seen.push(w.key_name.as_str());
    }
    for sig in &cp.signatures {
        let Some(w) = witnesses.iter().find(|w| w.key_name == sig.key_name) else {
            return Err(VerifyError::SchemaError); // untrusted signer
        };
        let want = compute_key_id(&w.key_name, w.sig_type, &w.public_key)?;
        if sig.key_id != want {
            return Err(VerifyError::BadKeyId);
        }
        check_cosignature(w.sig_type, &sig.body)?;
        cp.cosigned_by.push(sig.key_name.clone());
    }
    Ok(cp)
}

/// ML-DSA-44 signed message: `CosignedSubtree` (RFC 9846 §3 encoding)
/// `label[12]="subtree/v1\n\0" || len8(name) || name || u64be(ts) ||
/// len8(origin) || origin || u64be(0) || u64be(tree_size) || hash[32]`.
pub fn mldsa44_cosigned_message(
    cosigner_name: &str,
    timestamp: u64,
    origin: &str,
    tree_size: u64,
    root_hash: &[u8; 32],
) -> Result<Vec<u8>, VerifyError> {
    if cosigner_name.len() > 255 || origin.len() > 255 || !valid_signer_name(cosigner_name) {
        return Err(VerifyError::SchemaError);
    }
    let mut m = Vec::with_capacity(12 + 1 + cosigner_name.len() + 8 + 1 + origin.len() + 16 + 32);
    m.extend_from_slice(b"subtree/v1\n\0");
    m.push(cosigner_name.len() as u8);
    m.extend_from_slice(cosigner_name.as_bytes());
    m.extend_from_slice(&timestamp.to_be_bytes());
    m.push(origin.len() as u8);
    m.extend_from_slice(origin.as_bytes());
    m.extend_from_slice(&0u64.to_be_bytes()); // start = 0 (checkpoint)
    m.extend_from_slice(&tree_size.to_be_bytes()); // end = tree_size
    m.extend_from_slice(root_hash);
    Ok(m)
}

/// Ed25519 signed message (c2sp.org/tlog-cosignature §Ed25519):
/// `cosignature/v1\ntime <ts>\n` followed by the checkpoint body
/// verbatim (origin/size/root-b64 lines, LF-terminated).
pub fn ed25519_cosigned_message(timestamp: u64, body_text: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(64 + body_text.len());
    m.extend_from_slice(b"cosignature/v1\ntime ");
    m.extend_from_slice(timestamp.to_string().as_bytes());
    m.push(b'\n');
    m.extend_from_slice(body_text.as_bytes());
    m
}

/// Cryptographically verify one checkpoint cosignature against a
/// trusted witness: `key_id` match, exact body length, then FIPS 204
/// ML-DSA-44 over `CosignedSubtree` or strict Ed25519 over the
/// `cosignature/v1` block. Returns the cosigned timestamp.
pub fn verify_checkpoint_signature(
    cp: &Checkpoint,
    sig: &CheckpointSig,
    w: &TrustedWitness,
) -> Result<u64, VerifyError> {
    if w.key_name != sig.key_name {
        return Err(VerifyError::SchemaError);
    }
    if compute_key_id(&w.key_name, w.sig_type, &w.public_key)? != sig.key_id {
        return Err(VerifyError::BadKeyId);
    }
    let ts = check_cosignature(w.sig_type, &sig.body)?;
    let raw_sig = &sig.body[8..];
    match w.sig_type {
        SIG_TYPE_MLDSA44 => {
            let msg = mldsa44_cosigned_message(
                &w.key_name,
                ts,
                &cp.origin,
                cp.tree_size,
                &cp.root_hash,
            )?;
            pq::verify(AlgorithmId::MlDsa44, &w.public_key, &msg, b"", raw_sig)
        }
        SIG_TYPE_ED25519 => {
            let msg = ed25519_cosigned_message(ts, &cp.body_text);
            pq::verify(AlgorithmId::Ed25519Strict, &w.public_key, &msg, b"", raw_sig)
        }
        _ => Err(VerifyError::SchemaError),
    }
    .map(|()| ts)
}

/// Split-view / equivocation gate over a set of checkpoint texts for
/// one anchor: same `origin` + same `tree_size` with two distinct
/// `root_hash`es is equivocation; a `tree_size` that regresses below a
/// previously seen size for that origin is a truncation attempt.
pub fn check_split_view(texts: &[String]) -> Result<(), VerifyError> {
    let mut by_origin: BTreeMap<String, BTreeMap<u64, [u8; 32]>> = BTreeMap::new();
    let mut max_size: BTreeMap<String, u64> = BTreeMap::new();
    for text in texts {
        let cp = parse_checkpoint(text)?;
        let sizes = by_origin.entry(cp.origin.clone()).or_default();
        if let Some(prev) = sizes.get(&cp.tree_size) {
            if *prev != cp.root_hash {
                return Err(VerifyError::SchemaError); // equivocation
            }
        } else {
            sizes.insert(cp.tree_size, cp.root_hash);
        }
        let hi = max_size.get(&cp.origin).copied().unwrap_or(0);
        if cp.tree_size < hi {
            return Err(VerifyError::SchemaError); // tree_size regression
        }
        max_size.insert(cp.origin.clone(), hi.max(cp.tree_size));
    }
    Ok(())
}

// --- RFC 9995 §4 COSE Hash Envelope / RFC 9942 COSE Receipt ----------

/// `payload_hash_alg` `-16` (SHA-256), RFC 9995.
pub const PAYLOAD_HASH_ALG_SHA256: i64 = -16;
/// `alg` `-49` (ML-DSA-65, RFC 9964).
pub const COSE_ALG_MLDSA65: i64 = -49;
/// Session payload content type bound into protected label 259.
pub const SESSION_CONTENT_TYPE: &str = "application/vnd.qorhub.session.v2+json";

/// Norm CBOR-int-label map of a `Value::Object` (keys are JSON strings
/// that must each parse as an integer label; duplicates reject).
fn label_map(obj: &Value) -> Result<BTreeMap<i64, &Value>, VerifyError> {
    let Value::Object(rows) = obj else {
        return Err(VerifyError::SchemaError);
    };
    let mut out = BTreeMap::new();
    for (k, v) in rows {
        let label: i64 = k.parse().map_err(|_| VerifyError::SchemaError)?;
        if out.insert(label, v).is_some() {
            return Err(VerifyError::SchemaError);
        }
    }
    Ok(out)
}

fn req_hex64(v: Option<&Value>) -> Result<[u8; 32], VerifyError> {
    match v {
        Some(Value::String(s)) => {
            decode_hex(s, 32).and_then(|b| b.try_into().ok()).ok_or(VerifyError::SchemaError)
        }
        _ => Err(VerifyError::SchemaError),
    }
}

/// Verified summary of an RFC 9995 §4 COSE Hash Envelope.
#[derive(Clone, Debug)]
pub struct HashEnvelopeInfo {
    pub kid: [u8; 32],
    pub iss: String,
    pub sub: String,
    pub payload_hash_sha256: [u8; 32],
}

/// Validate an RFC 9995 §4 COSE Hash Envelope in JSON-mapped form.
/// `protected` is closed to `{1,4,15,258,259,260}`; `unprotected` is
/// closed strictly to `{394}` (any other label — including the
/// `258..260` hash-envelope labels — rejects).
pub fn validate_hash_envelope(env: &Value) -> Result<HashEnvelopeInfo, VerifyError> {
    let Value::Object(_) = env else {
        return Err(VerifyError::SchemaError);
    };
    let prot = label_map(env.get("protected").ok_or(VerifyError::SchemaError)?)?;
    for label in prot.keys() {
        if !matches!(*label, 1 | 4 | 15 | 258 | 259 | 260) {
            return Err(VerifyError::SchemaError);
        }
    }
    if prot.contains_key(&3) {
        return Err(VerifyError::SchemaError); // RFC 9995 §4
    }
    if let Some(unprot_v) = env.get("unprotected") {
        for (label, v) in label_map(unprot_v)? {
            if matches!(label, 258..=260) {
                return Err(VerifyError::SchemaError); // RFC 9995 §4
            }
            if label != 394 {
                return Err(VerifyError::SchemaError); // closed to receipts
            }
            let Some(items) = v.as_array() else {
                return Err(VerifyError::SchemaError);
            };
            for item in items {
                validate_cose_receipt(item)?;
            }
        }
    }
    if prot.get(&1).and_then(|v| v.as_int()) != Some(COSE_ALG_MLDSA65) {
        return Err(VerifyError::SchemaError);
    }
    let kid = req_hex64(prot.get(&4).copied())?;
    let claims = label_map(prot.get(&15).ok_or(VerifyError::SchemaError)?)?;
    if claims.len() != 2 || !claims.contains_key(&1) || !claims.contains_key(&2) {
        return Err(VerifyError::SchemaError);
    }
    let iss = claims[&1]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(VerifyError::SchemaError)?
        .to_string();
    let sub = claims[&2]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(VerifyError::SchemaError)?
        .to_string();
    if prot.get(&258).and_then(|v| v.as_int()) != Some(PAYLOAD_HASH_ALG_SHA256) {
        return Err(VerifyError::SchemaError);
    }
    if prot.get(&259).and_then(|v| v.as_str()) != Some(SESSION_CONTENT_TYPE) {
        return Err(VerifyError::SchemaError);
    }
    if let Some(loc) = prot.get(&260) {
        if loc.as_str().is_none_or(|s| s.is_empty()) {
            return Err(VerifyError::SchemaError);
        }
    }
    let payload_hash_sha256 = req_hex64(env.get("payload_hash_sha256"))?;
    if !matches!(env.get("payload"), Some(Value::Null)) {
        return Err(VerifyError::SchemaError); // detached hash envelope
    }
    Ok(HashEnvelopeInfo { kid, iss, sub, payload_hash_sha256 })
}

/// Verified summary of an RFC 9942 COSE Receipt.
#[derive(Clone, Debug)]
pub struct CoseReceiptInfo {
    pub vds: Vec<i64>,
    pub tree_size: u64,
    pub leaf_index: u64,
    pub inclusion_path: Vec<[u8; 32]>,
}

/// Validate an RFC 9942 COSE Receipt in JSON-mapped form:
/// `protected` exactly `{395: vds}` with `vds` a non-empty subset of
/// `{1,2,3}`, `unprotected` exactly `{396: {-1: [tree_size,
/// leaf_index, inclusion_path]}}`, `leaf_index < tree_size`,
/// `payload` detached `nil`.
pub fn validate_cose_receipt(receipt: &Value) -> Result<CoseReceiptInfo, VerifyError> {
    let prot = label_map(receipt.get("protected").ok_or(VerifyError::SchemaError)?)?;
    if prot.len() != 1 || !prot.contains_key(&395) {
        return Err(VerifyError::SchemaError);
    }
    let vds = label_map(prot[&395])?;
    if vds.is_empty() || vds.keys().any(|k| !matches!(*k, 1..=3)) {
        return Err(VerifyError::SchemaError);
    }
    for v in vds.values() {
        if v.as_int().is_none() {
            return Err(VerifyError::SchemaError);
        }
    }
    let unprot = label_map(receipt.get("unprotected").ok_or(VerifyError::SchemaError)?)?;
    if unprot.len() != 1 || !unprot.contains_key(&396) {
        return Err(VerifyError::SchemaError);
    }
    let vdp = label_map(unprot[&396])?;
    if vdp.len() != 1 || !vdp.contains_key(&-1) {
        return Err(VerifyError::SchemaError);
    }
    let Some(proof) = vdp[&-1].as_array() else {
        return Err(VerifyError::SchemaError);
    };
    if proof.len() != 3 {
        return Err(VerifyError::SchemaError);
    }
    let to_u64 = |v: &Value| match v {
        Value::Int(i) if *i >= 0 => Ok(*i as u64),
        _ => Err(VerifyError::SchemaError),
    };
    let tree_size = to_u64(&proof[0])?;
    let leaf_index = to_u64(&proof[1])?;
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(VerifyError::SchemaError);
    }
    let Some(path_items) = proof[2].as_array() else {
        return Err(VerifyError::SchemaError);
    };
    let mut inclusion_path = Vec::with_capacity(path_items.len());
    for p in path_items {
        inclusion_path.push(req_hex64(Some(p))?);
    }
    if !matches!(receipt.get("payload"), Some(Value::Null)) {
        return Err(VerifyError::SchemaError);
    }
    Ok(CoseReceiptInfo {
        vds: vds.keys().copied().collect(),
        tree_size,
        leaf_index,
        inclusion_path,
    })
}

// --- anchor-policy quorum ---------------------------------------------

/// `qor.anchor_policy.v2` quorum identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnchorQuorum {
    RailA,
    RailB,
    RailABoth,
}

/// IoTeX PQAI chain ids (BunkerNet 4691 / Canary 4690 / Mainnet 4689).
pub const RAIL_B_CHAINS: [i64; 3] = [4689, 4690, 4691];

/// Pinned `qor.anchor_policy.v2` (never carried inside an anchor).
#[derive(Clone, Debug)]
pub struct AnchorPolicy {
    pub quorum: AnchorQuorum,
    pub witnesses: Vec<TrustedWitness>,
    /// Trusted SCITT issuer key thumbprints (envelope label 4).
    pub trusted_scitt_kids: Vec<[u8; 32]>,
    pub min_c2sp_cosignatures: usize,
    pub rail_b_chain_ids: Vec<i64>,
}

fn req_members(obj: &Value, allowed: &[&str]) -> Result<(), VerifyError> {
    let Value::Object(rows) = obj else {
        return Err(VerifyError::SchemaError);
    };
    for (k, _) in rows {
        if !allowed.contains(&k.as_str()) {
            return Err(VerifyError::SchemaError);
        }
    }
    Ok(())
}

fn req_base10_string(v: Option<&Value>) -> Result<u64, VerifyError> {
    match v {
        Some(Value::String(s)) => parse_u64_canonical(s).map_err(|_| VerifyError::SchemaError),
        _ => Err(VerifyError::SchemaError),
    }
}

/// Parse a `qor.anchor_policy.v2` JSON doc (schema-closed): every
/// member declared by the T-0272 schema, both adverse-action fields
/// pinned to `"REJECT"`, every trusted witness's declared `key_id_hex`
/// recomputed and matched.
pub fn parse_anchor_policy(doc: &Value) -> Result<AnchorPolicy, VerifyError> {
    req_members(
        doc,
        &[
            "schema",
            "policy_id",
            "quorum",
            "trusted_c2sp_witnesses",
            "trusted_scitt_keys",
            "min_c2sp_cosignatures",
            "rail_b_chain_ids",
            "equivocation_action",
            "split_view_action",
        ],
    )?;
    if doc.get("schema").and_then(|v| v.as_str()) != Some("qor.anchor_policy.v2") {
        return Err(VerifyError::SchemaError);
    }
    match doc.get("policy_id").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => {}
        _ => return Err(VerifyError::SchemaError),
    }
    let quorum = match doc.get("quorum").and_then(|v| v.as_str()) {
        Some("RailA") => AnchorQuorum::RailA,
        Some("RailB") => AnchorQuorum::RailB,
        Some("RailA && RailB") => AnchorQuorum::RailABoth,
        _ => return Err(VerifyError::SchemaError),
    };
    for field in ["equivocation_action", "split_view_action"] {
        if doc.get(field).and_then(|v| v.as_str()) != Some("REJECT") {
            return Err(VerifyError::SchemaError);
        }
    }
    let mut witnesses = Vec::new();
    for w in doc
        .get("trusted_c2sp_witnesses")
        .and_then(|v| v.as_array())
        .ok_or(VerifyError::SchemaError)?
    {
        req_members(w, &["key_name", "sig_type", "public_key_b64", "key_id_hex"])?;
        let key_name = w
            .get("key_name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or(VerifyError::SchemaError)?
            .to_string();
        let sig_type = match w.get("sig_type").and_then(|v| v.as_int()) {
            Some(4) => SIG_TYPE_ED25519,
            Some(6) => SIG_TYPE_MLDSA44,
            _ => return Err(VerifyError::SchemaError),
        };
        let public_key = b64_decode_strict(
            w.get("public_key_b64")
                .and_then(|v| v.as_str())
                .ok_or(VerifyError::SchemaError)?,
        )
        .map_err(|_| VerifyError::SchemaError)?;
        if cosig_pk_len(sig_type) != Some(public_key.len()) {
            return Err(VerifyError::SchemaError);
        }
        let declared = decode_hex(
            w.get("key_id_hex")
                .and_then(|v| v.as_str())
                .ok_or(VerifyError::SchemaError)?,
            4,
        )
        .ok_or(VerifyError::SchemaError)?;
        if compute_key_id(&key_name, sig_type, &public_key)?[..] != declared[..] {
            return Err(VerifyError::BadKeyId);
        }
        if witnesses
            .iter()
            .any(|t: &TrustedWitness| t.key_name == key_name)
        {
            return Err(VerifyError::SchemaError);
        }
        witnesses.push(TrustedWitness { key_name, sig_type, public_key });
    }
    let mut trusted_scitt_kids = Vec::new();
    for k in doc
        .get("trusted_scitt_keys")
        .and_then(|v| v.as_array())
        .ok_or(VerifyError::SchemaError)?
    {
        req_members(k, &["kid", "alg", "issuer"])?;
        if k.get("alg").and_then(|v| v.as_int()) != Some(COSE_ALG_MLDSA65) {
            return Err(VerifyError::SchemaError);
        }
        match k.get("issuer").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => {}
            _ => return Err(VerifyError::SchemaError),
        }
        trusted_scitt_kids.push(req_hex64(k.get("kid"))?);
    }
    let min_c2sp_cosignatures = match doc.get("min_c2sp_cosignatures").and_then(|v| v.as_int()) {
        Some(i) if (1..=16).contains(&i) => i as usize,
        _ => return Err(VerifyError::SchemaError),
    };
    let mut rail_b_chain_ids = Vec::new();
    for c in doc
        .get("rail_b_chain_ids")
        .and_then(|v| v.as_array())
        .ok_or(VerifyError::SchemaError)?
    {
        let id = c.as_int().ok_or(VerifyError::SchemaError)?;
        if !RAIL_B_CHAINS.contains(&id) || rail_b_chain_ids.contains(&id) {
            return Err(VerifyError::SchemaError);
        }
        rail_b_chain_ids.push(id);
    }
    Ok(AnchorPolicy {
        quorum,
        witnesses,
        trusted_scitt_kids,
        min_c2sp_cosignatures,
        rail_b_chain_ids,
    })
}

/// Verified result of an anchor evaluation.
#[derive(Clone, Debug)]
pub struct AnchorSummary {
    pub quorum: AnchorQuorum,
    pub rail_a_ok: bool,
    pub rail_b_ok: bool,
}

/// Unified Layer-3 anchor-evidence contract (§4): implementors prove
/// the session root's external finality against a pinned
/// `qor.anchor_policy.v2`. This is the only path that may elevate a
/// verdict to `VERIFIED_ANCHORED_PQ` — an unverifiable or absent
/// receipt never inflates.
pub trait AnchorReceipt {
    fn verify_anchor(&self, policy: &AnchorPolicy) -> Result<AnchorSummary, VerifyError>;
}

/// Parsed `qor.anchor.v2` evidence document.
#[derive(Clone, Debug)]
pub struct AnchorDoc {
    pub session_root_sha256: [u8; 32],
    pub anchored_epoch: u64,
    pub checkpoint_texts: Option<Vec<String>>,
    pub hash_envelope: Option<Value>,
    pub scitt_receipt: Option<Value>,
    pub rfc3161: Option<Value>,
    pub ots: Option<Value>,
    pub rail_b: Option<Value>,
}

fn req_nonempty_string(v: Option<&Value>) -> Result<(), VerifyError> {
    match v {
        Some(Value::String(s)) if !s.is_empty() => Ok(()),
        _ => Err(VerifyError::SchemaError),
    }
}

/// Parse a `qor.anchor.v2` JSON doc (schema-closed; at least one rail
/// required).
pub fn parse_anchor_doc(doc: &Value) -> Result<AnchorDoc, VerifyError> {
    req_members(
        doc,
        &["schema", "session_root_sha256", "anchored_epoch", "rail_a", "rail_b"],
    )?;
    if doc.get("schema").and_then(|v| v.as_str()) != Some("qor.anchor.v2") {
        return Err(VerifyError::SchemaError);
    }
    let session_root_sha256 = req_hex64(doc.get("session_root_sha256"))?;
    let anchored_epoch = req_base10_string(doc.get("anchored_epoch"))?;
    let mut out = AnchorDoc {
        session_root_sha256,
        anchored_epoch,
        checkpoint_texts: None,
        hash_envelope: None,
        scitt_receipt: None,
        rfc3161: None,
        ots: None,
        rail_b: None,
    };
    if let Some(rail_a) = doc.get("rail_a") {
        req_members(
            rail_a,
            &["checkpoint_texts", "hash_envelope", "scitt_receipt", "rfc3161", "ots"],
        )?;
        let texts = rail_a
            .get("checkpoint_texts")
            .and_then(|v| v.as_array())
            .ok_or(VerifyError::SchemaError)?;
        if texts.is_empty() {
            return Err(VerifyError::SchemaError);
        }
        let mut list = Vec::with_capacity(texts.len());
        for t in texts {
            let s = t.as_str().filter(|s| !s.is_empty()).ok_or(VerifyError::SchemaError)?;
            list.push(s.to_string());
        }
        out.checkpoint_texts = Some(list);
        out.hash_envelope = rail_a.get("hash_envelope").cloned();
        out.scitt_receipt = rail_a.get("scitt_receipt").cloned();
        out.rfc3161 = rail_a.get("rfc3161").cloned();
        out.ots = rail_a.get("ots").cloned();
        if let Some(v) = &out.rfc3161 {
            req_members(v, &["tsa_token_b64", "gen_time_unix_s", "tsa_url"])?;
            req_nonempty_string(v.get("tsa_token_b64"))?;
            req_base10_string(v.get("gen_time_unix_s"))?;
            if let Some(u) = v.get("tsa_url") {
                req_nonempty_string(Some(u))?;
            }
        }
        if let Some(v) = &out.ots {
            req_members(v, &["proof_b64", "bitcoin_block_height"])?;
            req_nonempty_string(v.get("proof_b64"))?;
            if let Some(b) = v.get("bitcoin_block_height") {
                if !matches!(b, Value::Int(i) if *i >= 0) {
                    return Err(VerifyError::SchemaError);
                }
            }
        }
    }
    if let Some(rail_b) = doc.get("rail_b") {
        req_members(
            rail_b,
            &[
                "chain_id",
                "epoch",
                "block_height",
                "session_root_sha256",
                "finality_checkpoint_sha256",
                "mba_address",
                "pq_scheme",
            ],
        )?;
        for f in ["chain_id", "epoch", "block_height", "session_root_sha256",
                      "finality_checkpoint_sha256", "mba_address"] {
            if rail_b.get(f).is_none() {
                return Err(VerifyError::SchemaError);
            }
        }
        out.rail_b = Some(rail_b.clone());
    }
    if out.checkpoint_texts.is_none() && out.rail_b.is_none() {
        return Err(VerifyError::SchemaError); // at least one rail required
    }
    Ok(out)
}

/// Production evaluation path (T-0273 Round-2): every counted C2SP
/// cosignature is cryptographically verified via
/// `verify_checkpoint_signature` (`pq::verify`) against the pinned
/// witness key. A single invalid/forged/flipped signature byte fails
/// the whole checkpoint closed — it can never satisfy quorum nor
/// elevate a verdict.
pub fn evaluate_anchor_policy(
    anchor: &AnchorDoc,
    policy: &AnchorPolicy,
) -> Result<AnchorSummary, VerifyError> {
    evaluate_impl(anchor, policy, true)
}

/// Structural-only evaluation for the T-0272 conformance corpus,
/// whose checkpoint signature bytes are opaque deterministic fixtures
/// (real crypto would reject them all). This performs NO signature
/// verification — it exists for spec-conformance vectors and test
/// scaffolding ONLY. It is never reachable from `AnchorReceipt::verify`
/// or `grade_chain_anchored`, which route exclusively through
/// `evaluate_anchor_policy`.
pub fn evaluate_anchor_policy_structural(
    anchor: &AnchorDoc,
    policy: &AnchorPolicy,
) -> Result<AnchorSummary, VerifyError> {
    evaluate_impl(anchor, policy, false)
}

/// Evaluate a parsed `qor.anchor.v2` doc against a pinned
/// `qor.anchor_policy.v2`. Rail A runs split-view rejection across all
/// checkpoint texts, then `verify_checkpoint_witnesses` on each —
/// EVERY checkpoint must independently carry `>= min_c2sp_cosignatures`
/// (T-0272 SHOULD: the quorum cannot be met by the last checkpoint
/// alone). Optional `hash_envelope` is validated whenever present;
/// when `scitt_receipt` is present the receipt is validated and the
/// envelope's `kid` must be policy-trusted. Rail B enforces the
/// chain-id allowlist, hex shapes, and root binding.
fn evaluate_impl(
    anchor: &AnchorDoc,
    policy: &AnchorPolicy,
    crypto: bool,
) -> Result<AnchorSummary, VerifyError> {
    let mut rail_a_ok = false;
    if let Some(texts) = &anchor.checkpoint_texts {
        check_split_view(texts)?;
        let mut every = true;
        for text in texts {
            let cp = verify_checkpoint_witnesses(text, &policy.witnesses)?;
            let mut verified = 0usize;
            for sig in &cp.signatures {
                let Some(w) = policy
                    .witnesses
                    .iter()
                    .find(|w| w.key_name == sig.key_name)
                else {
                    return Err(VerifyError::SchemaError); // untrusted signer
                };
                if crypto {
                    verify_checkpoint_signature(&cp, sig, w)?;
                }
                verified += 1;
            }
            if verified < policy.min_c2sp_cosignatures {
                every = false;
            }
        }
        rail_a_ok = every;
        if let Some(env) = &anchor.hash_envelope {
            let info = validate_hash_envelope(env)?;
            if anchor.scitt_receipt.is_some()
                && !policy.trusted_scitt_kids.contains(&info.kid)
            {
                return Err(VerifyError::SchemaError);
            }
        }
        if let Some(receipt) = &anchor.scitt_receipt {
            validate_cose_receipt(receipt)?;
        }
    }
    let mut rail_b_ok = false;
    if let Some(rail_b) = &anchor.rail_b {
        let chain_id = rail_b
            .get("chain_id")
            .and_then(|v| v.as_int())
            .ok_or(VerifyError::SchemaError)?;
        if !policy.rail_b_chain_ids.contains(&chain_id) || !RAIL_B_CHAINS.contains(&chain_id) {
            return Err(VerifyError::SchemaError);
        }
        req_base10_string(rail_b.get("epoch"))?;
        req_base10_string(rail_b.get("block_height"))?;
        req_hex64(rail_b.get("finality_checkpoint_sha256"))?;
        let root = req_hex64(rail_b.get("session_root_sha256"))?;
        if root != anchor.session_root_sha256 {
            return Err(VerifyError::SchemaError);
        }
        match rail_b.get("mba_address").and_then(|v| v.as_str()) {
            Some(a)
                if a.len() == 42
                    && a.starts_with("0x")
                    && decode_hex(&a[2..], 20).is_some() => {}
            _ => return Err(VerifyError::SchemaError),
        }
        if let Some(pq) = rail_b.get("pq_scheme") {
            if !matches!(
                pq.as_str(),
                Some("slh-dsa-sha2-192s" | "ml-dsa-65" | "ml-dsa-87")
            ) {
                return Err(VerifyError::SchemaError);
            }
        }
        rail_b_ok = true;
    }
    let satisfied = match policy.quorum {
        AnchorQuorum::RailA => rail_a_ok,
        AnchorQuorum::RailB => rail_b_ok,
        AnchorQuorum::RailABoth => rail_a_ok && rail_b_ok,
    };
    if !satisfied {
        return Err(VerifyError::SchemaError);
    }
    Ok(AnchorSummary { quorum: policy.quorum, rail_a_ok, rail_b_ok })
}

impl AnchorReceipt for AnchorDoc {
    fn verify_anchor(&self, policy: &AnchorPolicy) -> Result<AnchorSummary, VerifyError> {
        evaluate_anchor_policy(self, policy)
    }
}

/// Fold an optional `AnchorReceipt` verification into the §2.4
/// outcome: `None` → `Absent`, `Ok` → `Verified`, `Err` → `Failed`.
/// The resulting `AnchorOutcome` feeds
/// `verdict_v2::grade_chain_anchored`, which alone may emit
/// `VERIFIED_ANCHORED_PQ`.
pub fn anchor_outcome(
    receipt: Option<&dyn AnchorReceipt>,
    policy: &AnchorPolicy,
) -> AnchorOutcome {
    match receipt {
        None => AnchorOutcome::Absent,
        Some(r) => match r.verify_anchor(policy) {
            Ok(_) => AnchorOutcome::Verified,
            Err(_) => AnchorOutcome::Failed,
        },
    }
}

/// Evidence-gated chain grading (T-0258 SHOULD): compose
/// `anchor_outcome` with `verdict_v2::grade_chain_anchored` so the
/// verdict reflects a real anchor verification — never a
/// caller-supplied flag.
pub fn grade_chain_with_anchor(
    chain_ok: bool,
    receipt: Option<&dyn AnchorReceipt>,
    policy: &AnchorPolicy,
    hw_witnessed: bool,
) -> crate::verdict_v2::VerdictCode {
    crate::verdict_v2::grade_chain_anchored(
        chain_ok,
        anchor_outcome(receipt, policy),
        hw_witnessed,
    )
}

// --- Wave W1 outbox split-view & optional C2SP checkpoint cross-check ---

/// Summary of one signed `qor.lounge.inbox.v1` outbox envelope preserved
/// for split-view detection and conflict evidence reporting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxEnvelopeSummary {
    pub seat: String,
    pub host_epoch: u64,
    pub epoch_hop_seq: u64,
    pub kel_seq: u64,
    /// Canonical `SHA-256(canonicalize(kel_event))` bound at `kel_seq`.
    pub kel_event_sha256: [u8; 32],
    /// Parent `prev_pae_sha256` carried by this outbox envelope.
    pub prev_pae_sha256: [u8; 32],
    pub tree_sha256: [u8; 32],
    pub pae_sha256: [u8; 32],
    /// Raw signed envelope bytes preserved as dual-envelope conflict evidence.
    pub envelope_bytes: Vec<u8>,
}

/// Classification of an outbox split-view conflict.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SplitViewKind {
    /// Two envelopes share `(seat, host_epoch, epoch_hop_seq)` with
    /// distinct `tree_sha256` or `pae_sha256`.
    EpochHopEquivocation,
    /// Two distinct envelopes for the same `seat` claim the same parent
    /// `prev_pae_sha256` (outbox chain fork).
    PrevPaeFork,
    /// Two envelopes share `(seat, kel_seq)` with distinct
    /// `kel_event_sha256` digests (KEL equivocation).
    KelSeqEquivocation,
    /// Outbox `session_v2` Merkle root disagrees with a C2SP checkpoint
    /// at the same `(origin, tree_size)`.
    CheckpointRootMismatch,
}

/// Maximum envelopes inspected by `check_outbox_split_view`.
/// Matches `kel_v2::MAX_KEL_DUPLICITY_SCAN` so both Wave W1 scanners
/// share the same fail-closed upper bound.
pub const MAX_SPLIT_VIEW_SCAN: usize = crate::kel_v2::MAX_KEL_DUPLICITY_SCAN;

/// Dual-envelope conflict evidence emitted on outbox equivocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SplitViewConflict {
    pub kind: SplitViewKind,
    pub seat: String,
    pub first: OutboxEnvelopeSummary,
    pub second: OutboxEnvelopeSummary,
}

/// Fail-closed error from `check_outbox_split_view`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboxSplitViewError {
    /// Dual-envelope equivocation evidence.
    Conflict(alloc::boxed::Box<SplitViewConflict>),
    /// Envelope count exceeded `MAX_SPLIT_VIEW_SCAN`.
    ScanCapExceeded { actual: usize, limit: usize },
}

impl OutboxSplitViewError {
    /// Exact normative `VerdictCode` for dual-envelope conflicts.
    /// Scan-cap overflow is a kernel `BufferTooSmall` error, not a
    /// rollback verdict.
    pub const fn verdict_code(&self) -> Option<crate::verdict_v2::VerdictCode> {
        match self {
            Self::Conflict(c) => Some(c.verdict_code()),
            Self::ScanCapExceeded { .. } => None,
        }
    }

    /// Distinct fail-closed kernel error for this outcome.
    pub const fn kernel_error(&self) -> VerifyError {
        match self {
            Self::Conflict(_) => VerifyError::PrevHashMismatch,
            Self::ScanCapExceeded { .. } => VerifyError::BufferTooSmall,
        }
    }
}

impl SplitViewConflict {
    /// Exact normative `VerdictCode` for this conflict.
    pub const fn verdict_code(&self) -> crate::verdict_v2::VerdictCode {
        match self.kind {
            SplitViewKind::EpochHopEquivocation
            | SplitViewKind::PrevPaeFork
            | SplitViewKind::CheckpointRootMismatch => {
                crate::verdict_v2::VerdictCode::FailRollbackDetected
            }
            SplitViewKind::KelSeqEquivocation => crate::verdict_v2::VerdictCode::FailKelDuplicity,
        }
    }
}

/// Deterministic O(n log n) split-view detector over observed outbox
/// envelopes:
/// - Same `(seat, host_epoch, epoch_hop_seq)` with distinct `tree_sha256`
///   or `pae_sha256` -> `Err(Box<SplitViewConflict>)` with
///   `SplitViewKind::EpochHopEquivocation` (`FailRollbackDetected`).
/// - Same `(seat, prev_pae_sha256)` with distinct `pae_sha256` or
///   `tree_sha256` -> `Err(Box<SplitViewConflict>)` with
///   `SplitViewKind::PrevPaeFork` (`FailRollbackDetected`).
/// - Same `(seat, kel_seq)` with distinct `kel_event_sha256` ->
///   `Err(Box<SplitViewConflict>)` with `SplitViewKind::KelSeqEquivocation`
///   (`FailKelDuplicity`). Valid multi-hop chains under the same active
///   key share `(seat, kel_seq, kel_event_sha256)` and pass cleanly.
///
/// Both conflicting envelopes (including raw `envelope_bytes`) are
/// preserved in the returned `SplitViewConflict`.
///
/// Rejects slices exceeding `MAX_SPLIT_VIEW_SCAN` with
/// `OutboxSplitViewError::ScanCapExceeded` (fail closed).
pub fn check_outbox_split_view(
    envelopes: &[OutboxEnvelopeSummary],
) -> Result<(), OutboxSplitViewError> {
    if envelopes.len() > MAX_SPLIT_VIEW_SCAN {
        return Err(OutboxSplitViewError::ScanCapExceeded {
            actual: envelopes.len(),
            limit: MAX_SPLIT_VIEW_SCAN,
        });
    }
    let mut by_epoch_hop: BTreeMap<(&str, u64, u64), &OutboxEnvelopeSummary> = BTreeMap::new();
    let mut by_prev_pae: BTreeMap<(&str, [u8; 32]), &OutboxEnvelopeSummary> = BTreeMap::new();
    let mut by_kel_seq: BTreeMap<(&str, u64), &OutboxEnvelopeSummary> = BTreeMap::new();

    for env in envelopes {
        let epoch_key = (env.seat.as_str(), env.host_epoch, env.epoch_hop_seq);
        if let Some(&prev) = by_epoch_hop.get(&epoch_key) {
            if prev.tree_sha256 != env.tree_sha256 || prev.pae_sha256 != env.pae_sha256 {
                return Err(OutboxSplitViewError::Conflict(alloc::boxed::Box::new(
                    SplitViewConflict {
                        kind: SplitViewKind::EpochHopEquivocation,
                        seat: env.seat.clone(),
                        first: prev.clone(),
                        second: env.clone(),
                    },
                )));
            }
        } else {
            by_epoch_hop.insert(epoch_key, env);
        }

        let parent_key = (env.seat.as_str(), env.prev_pae_sha256);
        if let Some(&prev) = by_prev_pae.get(&parent_key) {
            if prev.pae_sha256 != env.pae_sha256 || prev.tree_sha256 != env.tree_sha256 {
                return Err(OutboxSplitViewError::Conflict(alloc::boxed::Box::new(
                    SplitViewConflict {
                        kind: SplitViewKind::PrevPaeFork,
                        seat: env.seat.clone(),
                        first: prev.clone(),
                        second: env.clone(),
                    },
                )));
            }
        } else {
            by_prev_pae.insert(parent_key, env);
        }

        let kel_key = (env.seat.as_str(), env.kel_seq);
        if let Some(&prev) = by_kel_seq.get(&kel_key) {
            if prev.kel_event_sha256 != env.kel_event_sha256 {
                return Err(OutboxSplitViewError::Conflict(alloc::boxed::Box::new(
                    SplitViewConflict {
                        kind: SplitViewKind::KelSeqEquivocation,
                        seat: env.seat.clone(),
                        first: prev.clone(),
                        second: env.clone(),
                    },
                )));
            }
        } else {
            by_kel_seq.insert(kel_key, env);
        }
    }
    Ok(())
}

/// Result of cross-checking an outbox `session_v2` Merkle root against
/// optional Layer 3 C2SP checkpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboxCheckpointStatus {
    /// No C2SP checkpoints were presented; chain grades as
    /// `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED` when signatures pass.
    Unanchored,
    /// Checkpoint root matched `outbox_merkle_root` at `expected_tree_size`
    /// and met cryptographic witness signature quorum.
    AnchoredMatched,
    /// Checkpoint root matched `outbox_merkle_root` structurally, but
    /// cryptographic witness quorum was not met or no trusted witnesses were supplied.
    RootMatchedUnwitnessed,
}

impl OutboxCheckpointStatus {
    /// Map to `AnchorOutcome` without ever inflating unanchored or
    /// unwitnessed checkpoints.
    pub const fn to_anchor_outcome(self) -> AnchorOutcome {
        match self {
            Self::Unanchored => AnchorOutcome::Absent,
            Self::AnchoredMatched => AnchorOutcome::Verified,
            Self::RootMatchedUnwitnessed => AnchorOutcome::Failed,
        }
    }
}

/// Cross-check an outbox `session_v2` Merkle root against optional
/// Layer 3 C2SP `tlog-checkpoint` texts:
/// - Empty `checkpoint_texts` -> `Ok(OutboxCheckpointStatus::Unanchored)`.
/// - Presented checkpoints require a non-empty `expected_origin` and
///   `expected_tree_size > 0`; empty origin, origin mismatch, or a
///   zero-size tree fail closed.
/// - Conflicting or regressing checkpoints -> `Err(VerifyError::SchemaError)`
///   via `check_split_view`.
/// - Any checkpoint at `tree_size == expected_tree_size` matching
///   `expected_origin` whose `root_hash != *outbox_merkle_root`
///   -> `Err(VerifyError::PrevHashMismatch)` (split-view root mismatch).
/// - Matching checkpoints are cryptographically checked against `witnesses`
///   via `verify_checkpoint_signature`: emits `AnchoredMatched` only when
///   at least `quorum` distinct trusted witnesses pass cryptographic
///   signature checks (`quorum > 0`). If earlier matching checkpoints lack
///   quorum, later matching checkpoints are still inspected before falling
///   back to `RootMatchedUnwitnessed`.
pub fn cross_check_outbox_checkpoint(
    outbox_merkle_root: &[u8; 32],
    expected_tree_size: u64,
    checkpoint_texts: &[String],
    expected_origin: &str,
    witnesses: &[TrustedWitness],
    quorum: usize,
) -> Result<OutboxCheckpointStatus, VerifyError> {
    if checkpoint_texts.is_empty() {
        return Ok(OutboxCheckpointStatus::Unanchored);
    }
    if expected_origin.is_empty() || expected_tree_size == 0 {
        return Err(VerifyError::SchemaError);
    }
    check_split_view(checkpoint_texts)?;
    let mut matched_anchored = false;
    let mut saw_root_match_unwitnessed = false;
    for text in checkpoint_texts {
        let cp = parse_checkpoint(text)?;
        if cp.origin != expected_origin {
            return Err(VerifyError::SchemaError);
        }
        if cp.tree_size == expected_tree_size {
            if cp.root_hash != *outbox_merkle_root {
                return Err(VerifyError::PrevHashMismatch);
            }
            let mut reached_quorum = false;
            if quorum > 0 && !witnesses.is_empty() {
                if let Ok(checked) = verify_checkpoint_witnesses(text, witnesses) {
                    let mut distinct_valid: BTreeSet<&str> = BTreeSet::new();
                    for sig in &checked.signatures {
                        if let Some(w) = witnesses.iter().find(|w| w.key_name == sig.key_name) {
                            if verify_checkpoint_signature(&checked, sig, w).is_ok() {
                                distinct_valid.insert(w.key_name.as_str());
                            }
                        }
                    }
                    if distinct_valid.len() >= quorum {
                        reached_quorum = true;
                    }
                }
            }
            if reached_quorum {
                matched_anchored = true;
            } else {
                saw_root_match_unwitnessed = true;
            }
        }
    }
    if matched_anchored {
        return Ok(OutboxCheckpointStatus::AnchoredMatched);
    }
    if saw_root_match_unwitnessed {
        return Ok(OutboxCheckpointStatus::RootMatchedUnwitnessed);
    }
    Err(VerifyError::SchemaError)
}
