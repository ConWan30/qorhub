//! Wave W1 `qor.lounge.inbox.v1` signed Git outbox payload framing,
//! chain continuity, split-view / equivocation detection, and
//! `qor-verify-core` Wave W1 decoupling hooks.
//!
//! Per Post-v2 QorLounge Adversarial & Serverless Governance Core Spec
//! (§§1, 3, 4.1, 5 Wave W1):
//! - Per-sender append-only orphan branches `qor/outbox/<seat>`.
//! - Payloads use 7-bit ASCII keys and decimal-string 64-bit counters
//!   under `qor-verify-core::jcs_v2`.
//! - Hash chaining binds `prev_pae_sha256 = SHA-256(PAE(prev))` via
//!   `dsse_v2::pae_sha256` (never raw signature bytes).
//! - Dual-pinned `(head_sha, tree_sha256)` uses
//!   `qor_witnessd::tree_hash::dual_pin_workspace`.
//! - Split-view / equivocation fails closed with exact `VerdictCode`
//!   (`FailRollbackDetected` or `FailKelDuplicity`) while preserving BOTH
//!   conflicting signed envelopes intact as forensic evidence.

use crate::PinnedKey;
use qor_verify_core::anchor_v2::{
    check_outbox_split_view, cross_check_outbox_checkpoint, OutboxCheckpointStatus,
    OutboxEnvelopeSummary, OutboxSplitViewError, TrustedWitness,
};
use qor_verify_core::dsse_v2::{
    b64url_decode, b64url_decoded_len, extract_prev_pae_sha256, pae_len, pae_sha256, pae_write,
    parse_envelope, parse_hex_sha256_field, verify_prev_pae_chain_link, ENVELOPE_VERSION_V2,
    LOUNGE_INBOX_PAYLOAD_TYPE, PAYLOAD_ENCODING_B64URL,
};
use qor_verify_core::jcs_v2::{validate_outbox_payload_v2, validate_v2};
use qor_verify_core::kel_v2::{
    bind_outbox_kel_seq, detect_outbox_kel_duplicity, kel_event_digest, validate_kel_event,
    OutboxKelBinding, MAX_KEL_EVENT,
};
use qor_verify_core::merkle_v2::{empty_root, merkle_root};
use qor_verify_core::pq;
use qor_verify_core::session_v2::{outbox_fold_digest, SessionVerifierV2};
use qor_verify_core::verdict_v2::{grade_outbox_chain, AnchorOutcome, OutboxFault, VerdictCode};
use qor_verify_core::{parse_strict, sha256_32, AlgorithmId, Value, VerifyError};
use qor_witnessd::tree_hash::{dual_pin_workspace, is_valid_commit_sha, DualPinnedTree, WitnessedWriteTaint};
use qor_witnessd::WitnessError;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

/// Normative Wave W1 outbox payload schema identifier.
pub const INBOX_SCHEMA_V1: &str = "qor.lounge.inbox.v1";
/// DSSE `payloadType` binding a `qor.lounge.inbox.v1` envelope.
pub const INBOX_PAYLOAD_TYPE: &[u8] = b"application/vnd.qorhub.lounge.inbox.v1+json";
/// Per-sender orphan branch prefix.
pub const OUTBOX_BRANCH_PREFIX: &str = "qor/outbox/";
/// Full Git ref prefix for per-sender orphan outbox branches.
pub const OUTBOX_REF_PREFIX: &str = "refs/heads/qor/outbox/";
/// Sentinel `prev_pae_sha256` for a sender's genesis envelope (`epoch_hop_seq == 0`).
pub const GENESIS_PREV_PAE_SHA256: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum seat identifier byte length.
pub const MAX_SEAT_LEN: usize = 64;
/// Maximum sibling blob references carried in one outbox envelope.
pub const MAX_BLOB_REFS: usize = 64;
/// Maximum witnessed write-taint tuples per `qor.lounge.inbox.v1` payload (Wave W4).
pub const MAX_WITNESSED_TAINTS: usize = 256;
/// Maximum raw DSSE envelope size accepted by outbox ingest.
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;
/// Maximum `message_kind` length.
pub const MAX_KIND_LEN: usize = 64;
/// Maximum `sender_scid` length.
pub const MAX_SCID_LEN: usize = 128;

/// Fail-closed outbox error variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxError {
    /// Seat name violates strict ASCII / Git ref-safe constraints.
    InvalidSeat(String),
    /// Git ref is not a valid `refs/heads/qor/outbox/<seat>` ref.
    InvalidOutboxRef(String),
    /// Envelope exceeds `MAX_ENVELOPE_BYTES`.
    EnvelopeTooLarge { actual: usize, max: usize },
    /// Outer `qor.dsse.v2` framing, base64url, or signature check failed.
    InvalidEnvelope(String),
    /// Signature verification failed or signer keyid is unpinned / unauthorized.
    SignatureInvalid(String),
    /// Payload failed `jcs_v2` canonicalization or 7-bit ASCII / decimal-string counter checks.
    NonCanonicalPayload(String),
    /// Payload schema field is missing, unknown, or malformed.
    InvalidPayloadField(&'static str),
    /// Dual-pinned `head_sha` or `tree_sha256` is malformed or mismatched.
    DualPinMismatch(String),
    /// Workspace tree measurement failed inside `qor-witnessd::tree_hash`.
    TreeHashFailed(String),
    /// `prev_pae_sha256` does not match the previous envelope's `SHA-256(PAE)`.
    ChainBreak { expected: String, actual: String },
    /// `(host_epoch, epoch_hop_seq)` regressed or skipped out of order.
    EpochRegression {
        seat: String,
        last_epoch: u64,
        last_hop: u64,
        got_epoch: u64,
        got_hop: u64,
    },
    /// `kel_seq` regressed below the sender's last accepted KEL sequence.
    KelSeqRegression {
        seat: String,
        last_kel_seq: u64,
        got_kel_seq: u64,
    },
    /// `kel_v2` chain verification or duplicity check rejected the sender's KEL.
    KelInvalid { verdict: VerdictCode, detail: String },
    /// Split-view / equivocation detected; BOTH conflicting envelopes are preserved intact.
    EquivocationDetected(Box<ConflictEvidence>),
    /// Seat was permanently quarantined after a prior equivocation or rollback conflict.
    SeatQuarantined {
        seat: String,
        verdict: VerdictCode,
        reason: String,
    },
    /// Layer 3 C2SP checkpoint split-view check failed.
    CheckpointSplitView(String),
    /// Underlying `qor-verify-core` kernel error.
    Kernel(VerifyError),
}

impl fmt::Display for OutboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSeat(s) => write!(f, "invalid outbox seat: {s}"),
            Self::InvalidOutboxRef(r) => write!(f, "invalid outbox ref: {r}"),
            Self::EnvelopeTooLarge { actual, max } => {
                write!(f, "outbox envelope size {actual} exceeds limit {max}")
            }
            Self::InvalidEnvelope(m) => write!(f, "invalid DSSE envelope: {m}"),
            Self::SignatureInvalid(m) => write!(f, "outbox signature invalid: {m}"),
            Self::NonCanonicalPayload(m) => write!(f, "non-canonical payload: {m}"),
            Self::InvalidPayloadField(k) => write!(f, "invalid payload field: {k}"),
            Self::DualPinMismatch(m) => write!(f, "dual-pin mismatch: {m}"),
            Self::TreeHashFailed(m) => write!(f, "tree hash failed: {m}"),
            Self::ChainBreak { expected, actual } => {
                write!(f, "prev_pae_sha256 chain break: expected {expected}, got {actual}")
            }
            Self::EpochRegression {
                seat,
                last_epoch,
                last_hop,
                got_epoch,
                got_hop,
            } => write!(
                f,
                "epoch/hop regression for {seat}: last=({last_epoch},{last_hop}) got=({got_epoch},{got_hop})"
            ),
            Self::KelSeqRegression {
                seat,
                last_kel_seq,
                got_kel_seq,
            } => write!(
                f,
                "kel_seq regression for {seat}: last={last_kel_seq} got={got_kel_seq}"
            ),
            Self::KelInvalid { verdict, detail } => {
                write!(f, "KEL validation failed ({verdict:?}): {detail}")
            }
            Self::EquivocationDetected(ev) => write!(
                f,
                "equivocation detected for {} ({:?}): {}",
                ev.seat, ev.verdict, ev.reason
            ),
            Self::SeatQuarantined {
                seat,
                verdict,
                reason,
            } => write!(
                f,
                "seat {seat} is quarantined ({verdict:?}): {reason}"
            ),
            Self::CheckpointSplitView(m) => write!(f, "checkpoint split-view: {m}"),
            Self::Kernel(e) => write!(f, "kernel error: {e:?}"),
        }
    }
}

impl std::error::Error for OutboxError {}

impl From<VerifyError> for OutboxError {
    fn from(e: VerifyError) -> Self {
        Self::Kernel(e)
    }
}

impl From<WitnessError> for OutboxError {
    fn from(e: WitnessError) -> Self {
        Self::TreeHashFailed(e.to_string())
    }
}

/// Validates a seat identifier for `qor/outbox/<seat>`.
///
/// Strictly ASCII `[A-Za-z0-9_-]`, 1..=`MAX_SEAT_LEN` bytes, cannot begin
/// with `-` or `.` (prevents Git option injection and path traversal).
pub fn validate_seat(seat: &str) -> Result<(), OutboxError> {
    if seat.is_empty() || seat.len() > MAX_SEAT_LEN {
        return Err(OutboxError::InvalidSeat(seat.to_string()));
    }
    let bytes = seat.as_bytes();
    if bytes[0] == b'-' || bytes[0] == b'.' {
        return Err(OutboxError::InvalidSeat(seat.to_string()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(OutboxError::InvalidSeat(seat.to_string()));
    }
    Ok(())
}

/// Returns `qor/outbox/<seat>` after strict seat validation.
pub fn outbox_branch(seat: &str) -> Result<String, OutboxError> {
    validate_seat(seat)?;
    Ok(format!("{OUTBOX_BRANCH_PREFIX}{seat}"))
}

/// Returns `refs/heads/qor/outbox/<seat>` after strict seat validation.
pub fn outbox_ref(seat: &str) -> Result<String, OutboxError> {
    validate_seat(seat)?;
    Ok(format!("{OUTBOX_REF_PREFIX}{seat}"))
}

/// Parses and validates `<seat>` from `refs/heads/qor/outbox/<seat>`.
pub fn parse_outbox_ref(ref_name: &str) -> Result<&str, OutboxError> {
    let seat = ref_name
        .strip_prefix(OUTBOX_REF_PREFIX)
        .ok_or_else(|| OutboxError::InvalidOutboxRef(ref_name.to_string()))?;
    validate_seat(seat).map_err(|_| OutboxError::InvalidOutboxRef(ref_name.to_string()))?;
    Ok(seat)
}

/// Sibling Git blob reference offloaded alongside an outbox envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRef {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

/// Wave W1 `qor.lounge.inbox.v1` canonical payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxMessageV1 {
    pub seat: String,
    pub recipient_seat: String,
    pub message_kind: String,
    pub prev_pae_sha256: String,
    pub host_epoch: u64,
    pub epoch_hop_seq: u64,
    pub kel_seq: u64,
    pub head_sha: String,
    pub tree_sha256: String,
    pub body_sha256: String,
    pub blob_refs: Vec<BlobRef>,
    pub sender_scid: Option<String>,
    /// Wave W4 dual-plane `(path, blob_sha256, taint_tier, products_root)` records.
    pub witnessed_taints: Vec<WitnessedWriteTaint>,
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_ascii_7bit_clean(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

fn validate_blob_rel_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 256 || path.starts_with('/') || path.ends_with('/') {
        return false;
    }
    if !path
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
    {
        return false;
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

fn parse_decimal_u64_str(v: &Value, field: &'static str) -> Result<u64, OutboxError> {
    let s = v
        .as_str()
        .ok_or(OutboxError::NonCanonicalPayload(format!(
            "{field} must be a decimal ASCII string"
        )))?;
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
        return Err(OutboxError::NonCanonicalPayload(format!(
            "{field} has non-canonical decimal encoding"
        )));
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OutboxError::NonCanonicalPayload(format!(
            "{field} must contain ASCII digits only"
        )));
    }
    s.parse::<u64>()
        .map_err(|_| OutboxError::InvalidPayloadField(field))
}

fn hex_lower_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Unpadded base64url encoder for canonical DSSE envelope construction.
pub fn b64url_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
        out.push(TBL[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn json_escape_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        out.push(ch);
    }
    out.push('"');
    out
}

impl InboxMessageV1 {
    /// Computes dual-pinned `(head_sha, tree_sha256)` via `qor-witnessd::tree_hash`.
    pub fn dual_pin_from_workspace(
        head_sha: &str,
        workspace_root: &Path,
    ) -> Result<DualPinnedTree, OutboxError> {
        Ok(dual_pin_workspace(head_sha, workspace_root)?)
    }

    /// Validates all structural, 7-bit ASCII, seat, hex, and blob-path rules.
    pub fn validate(&self) -> Result<(), OutboxError> {
        validate_seat(&self.seat)?;
        validate_seat(&self.recipient_seat)?;
        if !is_ascii_7bit_clean(&self.message_kind, MAX_KIND_LEN) {
            return Err(OutboxError::InvalidPayloadField("message_kind"));
        }
        if !is_lower_hex64(&self.prev_pae_sha256) {
            return Err(OutboxError::InvalidPayloadField("prev_pae_sha256"));
        }
        if !is_valid_commit_sha(&self.head_sha) {
            return Err(OutboxError::DualPinMismatch(
                "head_sha must be 40-hex SHA-1 or 64-hex SHA-256 lowercase".into(),
            ));
        }
        if !is_lower_hex64(&self.tree_sha256) {
            return Err(OutboxError::DualPinMismatch(
                "tree_sha256 must be 64-hex lowercase sha256".into(),
            ));
        }
        if !is_lower_hex64(&self.body_sha256) {
            return Err(OutboxError::InvalidPayloadField("body_sha256"));
        }
        if self.blob_refs.len() > MAX_BLOB_REFS {
            return Err(OutboxError::InvalidPayloadField("blob_refs"));
        }
        for b in &self.blob_refs {
            if !validate_blob_rel_path(&b.path) || !is_lower_hex64(&b.sha256) {
                return Err(OutboxError::InvalidPayloadField("blob_refs"));
            }
        }
        if let Some(scid) = &self.sender_scid {
            if !is_ascii_7bit_clean(scid, MAX_SCID_LEN) {
                return Err(OutboxError::InvalidPayloadField("sender_scid"));
            }
        }
        if self.witnessed_taints.len() > MAX_WITNESSED_TAINTS {
            return Err(OutboxError::InvalidPayloadField("witnessed_taints"));
        }
        let mut prev_path: Option<&str> = None;
        for wt in &self.witnessed_taints {
            if wt.validate().is_err() || !is_ascii_7bit_clean(&wt.path, 256) {
                return Err(OutboxError::InvalidPayloadField("witnessed_taints"));
            }
            if let Some(prev) = prev_path {
                if wt.path.as_str() <= prev {
                    return Err(OutboxError::InvalidPayloadField("witnessed_taints"));
                }
            }
            prev_path = Some(&wt.path);
        }
        Ok(())
    }

    /// Serializes to deterministic JCS-v2 canonical JSON (7-bit ASCII keys in
    /// UTF-16 lexicographic order, decimal-string 64-bit counters).
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, OutboxError> {
        self.validate()?;
        let mut s = String::with_capacity(512);
        s.push('{');
        // Keys strictly in ASCII / UTF-16 sorted order:
        // blob_refs, body_sha256, epoch_hop_seq, head_sha, host_epoch,
        // kel_seq, message_kind, prev_pae_sha256, recipient_seat, schema,
        // seat, [sender_scid], tree_sha256
        s.push_str("\"blob_refs\":[");
        for (idx, b) in self.blob_refs.iter().enumerate() {
            if idx > 0 {
                s.push(',');
            }
            s.push_str("{\"bytes\":\"");
            s.push_str(&b.bytes.to_string());
            s.push_str("\",\"path\":");
            s.push_str(&json_escape_ascii(&b.path));
            s.push_str(",\"sha256\":");
            s.push_str(&json_escape_ascii(&b.sha256));
            s.push('}');
        }
        s.push_str("],\"body_sha256\":");
        s.push_str(&json_escape_ascii(&self.body_sha256));
        s.push_str(",\"epoch_hop_seq\":\"");
        s.push_str(&self.epoch_hop_seq.to_string());
        s.push_str("\",\"head_sha\":");
        s.push_str(&json_escape_ascii(&self.head_sha));
        s.push_str(",\"host_epoch\":\"");
        s.push_str(&self.host_epoch.to_string());
        s.push_str("\",\"kel_seq\":\"");
        s.push_str(&self.kel_seq.to_string());
        s.push_str("\",\"message_kind\":");
        s.push_str(&json_escape_ascii(&self.message_kind));
        s.push_str(",\"prev_pae_sha256\":");
        s.push_str(&json_escape_ascii(&self.prev_pae_sha256));
        s.push_str(",\"recipient_seat\":");
        s.push_str(&json_escape_ascii(&self.recipient_seat));
        s.push_str(",\"schema\":");
        s.push_str(&json_escape_ascii(INBOX_SCHEMA_V1));
        s.push_str(",\"seat\":");
        s.push_str(&json_escape_ascii(&self.seat));
        if let Some(scid) = &self.sender_scid {
            s.push_str(",\"sender_scid\":");
            s.push_str(&json_escape_ascii(scid));
        }
        s.push_str(",\"tree_sha256\":");
        s.push_str(&json_escape_ascii(&self.tree_sha256));
        if !self.witnessed_taints.is_empty() {
            s.push_str(",\"witnessed_taints\":[");
            for (idx, wt) in self.witnessed_taints.iter().enumerate() {
                if idx > 0 {
                    s.push(',');
                }
                s.push_str("{\"blob_sha256\":");
                s.push_str(&json_escape_ascii(&wt.blob_sha256));
                s.push_str(",\"path\":");
                s.push_str(&json_escape_ascii(&wt.path));
                s.push_str(",\"products_root\":");
                s.push_str(&json_escape_ascii(&wt.products_root));
                s.push_str(",\"taint_tier\":");
                s.push_str(&json_escape_ascii(&wt.taint_tier));
                s.push('}');
            }
            s.push(']');
        }
        s.push('}');

        let bytes = s.into_bytes();
        validate_v2(&bytes)
            .map_err(|e| OutboxError::NonCanonicalPayload(format!("jcs_v2: {e:?}")))?;
        validate_outbox_payload_v2(&bytes)
            .map_err(|e| OutboxError::NonCanonicalPayload(format!("outbox jcs_v2: {e:?}")))?;
        Ok(bytes)
    }

    /// Parses and validates a canonical `qor.lounge.inbox.v1` JSON payload.
    ///
    /// Fails closed on non-canonical JCS-v2 bytes, non-7-bit-ASCII keys,
    /// unknown fields, or numeric instead of decimal-string 64-bit counters.
    pub fn from_canonical_json(raw: &[u8]) -> Result<Self, OutboxError> {
        validate_v2(raw)
            .map_err(|e| OutboxError::NonCanonicalPayload(format!("jcs_v2: {e:?}")))?;
        validate_outbox_payload_v2(raw)
            .map_err(|e| OutboxError::NonCanonicalPayload(format!("outbox jcs_v2: {e:?}")))?;
        let val = parse_strict(raw)
            .map_err(|e| OutboxError::NonCanonicalPayload(format!("parse_strict: {e:?}")))?;
        let Value::Object(obj) = &val else {
            return Err(OutboxError::InvalidPayloadField("root"));
        };

        const ALLOWED: &[&str] = &[
            "blob_refs",
            "body_sha256",
            "epoch_hop_seq",
            "head_sha",
            "host_epoch",
            "kel_seq",
            "message_kind",
            "prev_pae_sha256",
            "recipient_seat",
            "schema",
            "seat",
            "sender_scid",
            "tree_sha256",
            "witnessed_taints",
        ];
        for (k, _) in obj {
            if !k.bytes().all(|b| b.is_ascii() && !b.is_ascii_control()) {
                return Err(OutboxError::NonCanonicalPayload(format!(
                    "non-7-bit-ASCII key: {k}"
                )));
            }
            if !ALLOWED.contains(&k.as_str()) {
                return Err(OutboxError::InvalidPayloadField("unknown_field"));
            }
        }

        let req_str = |k: &'static str| -> Result<String, OutboxError> {
            val.get(k)
                .and_then(Value::as_str)
                .map(|s| s.to_string())
                .ok_or(OutboxError::InvalidPayloadField(k))
        };

        let schema = req_str("schema")?;
        if schema != INBOX_SCHEMA_V1 {
            return Err(OutboxError::InvalidPayloadField("schema"));
        }

        let host_epoch = parse_decimal_u64_str(
            val.get("host_epoch")
                .ok_or(OutboxError::InvalidPayloadField("host_epoch"))?,
            "host_epoch",
        )?;
        let epoch_hop_seq = parse_decimal_u64_str(
            val.get("epoch_hop_seq")
                .ok_or(OutboxError::InvalidPayloadField("epoch_hop_seq"))?,
            "epoch_hop_seq",
        )?;
        let kel_seq = parse_decimal_u64_str(
            val.get("kel_seq")
                .ok_or(OutboxError::InvalidPayloadField("kel_seq"))?,
            "kel_seq",
        )?;

        let blob_arr = val
            .get("blob_refs")
            .and_then(Value::as_array)
            .ok_or(OutboxError::InvalidPayloadField("blob_refs"))?;
        if blob_arr.len() > MAX_BLOB_REFS {
            return Err(OutboxError::InvalidPayloadField("blob_refs"));
        }
        let mut blob_refs = Vec::with_capacity(blob_arr.len());
        for entry in blob_arr {
            let Value::Object(bobj) = entry else {
                return Err(OutboxError::InvalidPayloadField("blob_refs"));
            };
            for (bk, _) in bobj {
                if !matches!(bk.as_str(), "bytes" | "path" | "sha256") {
                    return Err(OutboxError::InvalidPayloadField("blob_refs"));
                }
            }
            let bytes = parse_decimal_u64_str(
                entry.get("bytes")
                    .ok_or(OutboxError::InvalidPayloadField("blob_refs"))?,
                "blob_refs.bytes",
            )?;
            let path = entry
                .get("path")
                .and_then(Value::as_str)
                .ok_or(OutboxError::InvalidPayloadField("blob_refs"))?
                .to_string();
            let sha256 = entry
                .get("sha256")
                .and_then(Value::as_str)
                .ok_or(OutboxError::InvalidPayloadField("blob_refs"))?
                .to_string();
            blob_refs.push(BlobRef { path, sha256, bytes });
        }

        let sender_scid = match val.get("sender_scid") {
            Some(v) => Some(
                v.as_str()
                    .ok_or(OutboxError::InvalidPayloadField("sender_scid"))?
                    .to_string(),
            ),
            None => None,
        };

        let mut witnessed_taints = Vec::new();
        if let Some(wt_val) = val.get("witnessed_taints") {
            let wt_arr = wt_val
                .as_array()
                .ok_or(OutboxError::InvalidPayloadField("witnessed_taints"))?;
            if wt_arr.len() > MAX_WITNESSED_TAINTS {
                return Err(OutboxError::InvalidPayloadField("witnessed_taints"));
            }
            for entry in wt_arr {
                let Value::Object(wobj) = entry else {
                    return Err(OutboxError::InvalidPayloadField("witnessed_taints"));
                };
                for (wk, _) in wobj {
                    if !matches!(
                        wk.as_str(),
                        "blob_sha256" | "path" | "products_root" | "taint_tier"
                    ) {
                        return Err(OutboxError::InvalidPayloadField("witnessed_taints"));
                    }
                }
                let path = entry
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or(OutboxError::InvalidPayloadField("witnessed_taints"))?
                    .to_string();
                let blob_sha256 = entry
                    .get("blob_sha256")
                    .and_then(Value::as_str)
                    .ok_or(OutboxError::InvalidPayloadField("witnessed_taints"))?
                    .to_string();
                let taint_tier = entry
                    .get("taint_tier")
                    .and_then(Value::as_str)
                    .ok_or(OutboxError::InvalidPayloadField("witnessed_taints"))?
                    .to_string();
                let products_root = entry
                    .get("products_root")
                    .and_then(Value::as_str)
                    .ok_or(OutboxError::InvalidPayloadField("witnessed_taints"))?
                    .to_string();
                witnessed_taints.push(WitnessedWriteTaint {
                    path,
                    blob_sha256,
                    taint_tier,
                    products_root,
                });
            }
        }

        let msg = Self {
            seat: req_str("seat")?,
            recipient_seat: req_str("recipient_seat")?,
            message_kind: req_str("message_kind")?,
            prev_pae_sha256: req_str("prev_pae_sha256")?,
            host_epoch,
            epoch_hop_seq,
            kel_seq,
            head_sha: req_str("head_sha")?,
            tree_sha256: req_str("tree_sha256")?,
            body_sha256: req_str("body_sha256")?,
            blob_refs,
            sender_scid,
            witnessed_taints,
        };
        msg.validate()?;
        // Strict round-trip canonicality check: raw bytes must match canonical form exactly.
        let canonical = msg.to_canonical_json()?;
        if canonical.as_slice() != raw {
            return Err(OutboxError::NonCanonicalPayload(
                "payload bytes are not in canonical JCS-v2 order".into(),
            ));
        }
        Ok(msg)
    }

    /// Computes canonical `SHA-256(PAE(INBOX_PAYLOAD_TYPE, canonical_payload))`
    /// via `qor_verify_core::dsse_v2::pae_sha256`.
    pub fn pae_sha256(&self) -> Result<[u8; 32], OutboxError> {
        let payload = self.to_canonical_json()?;
        Ok(pae_sha256(INBOX_PAYLOAD_TYPE, &payload))
    }

    /// Lowercase hex of `pae_sha256()`.
    pub fn pae_sha256_hex(&self) -> Result<String, OutboxError> {
        Ok(hex_lower_32(&self.pae_sha256()?))
    }
}

/// Builds a canonical `qor.dsse.v2` JSON envelope over `payload_bytes`
/// with the supplied signature bytes, algorithm, and keyid.
pub fn build_dsse_envelope(
    payload_bytes: &[u8],
    alg: AlgorithmId,
    keyid: &str,
    signature: &[u8],
) -> Result<Vec<u8>, OutboxError> {
    if !is_ascii_7bit_clean(keyid, 128) {
        return Err(OutboxError::InvalidEnvelope("invalid keyid".into()));
    }
    let payload_type = std::str::from_utf8(INBOX_PAYLOAD_TYPE)
        .map_err(|_| OutboxError::InvalidEnvelope("non-UTF8 payloadType".into()))?;
    let payload_b64 = b64url_encode(payload_bytes);
    let sig_b64 = b64url_encode(signature);
    let json = format!(
        "{{\"envelopeVersion\":\"{ENVELOPE_VERSION_V2}\",\"payload\":\"{payload_b64}\",\"payloadEncoding\":\"{PAYLOAD_ENCODING_B64URL}\",\"payloadType\":\"{payload_type}\",\"signatures\":[{{\"alg\":\"{}\",\"keyid\":\"{keyid}\",\"sig\":\"{sig_b64}\"}}]}}",
        alg.name()
    );
    let raw = json.into_bytes();
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Err(OutboxError::EnvelopeTooLarge {
            actual: raw.len(),
            max: MAX_ENVELOPE_BYTES,
        });
    }
    Ok(raw)
}

/// Constructs exact DSSE PAE bytes for `INBOX_PAYLOAD_TYPE` and `payload_bytes`.
pub fn inbox_pae_bytes(payload_bytes: &[u8]) -> Result<Vec<u8>, OutboxError> {
    let mut pae = vec![0u8; pae_len(INBOX_PAYLOAD_TYPE, payload_bytes)];
    let n = pae_write(INBOX_PAYLOAD_TYPE, payload_bytes, &mut pae)?;
    pae.truncate(n);
    Ok(pae)
}

/// Verified outbox envelope retaining the exact raw DSSE bytes for forensic
/// preservation on split-view / equivocation.
///
/// Fields are private: the only constructor is `verify_outbox_envelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOutboxEnvelope {
    raw_envelope: Vec<u8>,
    /// Canonical payload bytes recovered after signature checks.
    canonical_payload: Vec<u8>,
    message: InboxMessageV1,
    pae_sha256: [u8; 32],
    pae_sha256_hex: String,
    signer_keyids: BTreeSet<String>,
}

impl VerifiedOutboxEnvelope {
    /// Exact raw DSSE envelope bytes.
    pub fn raw_envelope(&self) -> &[u8] {
        &self.raw_envelope
    }

    /// Canonical payload bytes recovered after signature checks.
    pub fn canonical_payload(&self) -> &[u8] {
        &self.canonical_payload
    }

    /// Parsed `qor.lounge.inbox.v1` message.
    pub fn message(&self) -> &InboxMessageV1 {
        &self.message
    }

    /// `SHA-256(PAE)` digest bound at verification time.
    pub fn pae_sha256(&self) -> &[u8; 32] {
        &self.pae_sha256
    }

    /// Lowercase hex of `pae_sha256`.
    pub fn pae_sha256_hex(&self) -> &str {
        &self.pae_sha256_hex
    }

    /// Signer keyids that passed pin and signature checks.
    pub fn signer_keyids(&self) -> &BTreeSet<String> {
        &self.signer_keyids
    }
}

/// Cryptographically verifies a raw `qor.dsse.v2` `qor.lounge.inbox.v1`
/// envelope BEFORE parsing inner payload JSON (fail-closed ordering contract).
pub fn verify_outbox_envelope(
    raw_envelope: &[u8],
    seat_keys: &BTreeMap<String, PinnedKey>,
    expected_seat: Option<&str>,
) -> Result<VerifiedOutboxEnvelope, OutboxError> {
    if raw_envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(OutboxError::EnvelopeTooLarge {
            actual: raw_envelope.len(),
            max: MAX_ENVELOPE_BYTES,
        });
    }
    let env = parse_envelope(raw_envelope)
        .map_err(|e| OutboxError::InvalidEnvelope(format!("{e:?}")))?;
    if env.payload_type.as_bytes() != INBOX_PAYLOAD_TYPE {
        return Err(OutboxError::InvalidEnvelope(format!(
            "unexpected payloadType: {}",
            env.payload_type
        )));
    }
    let plen = b64url_decoded_len(env.payload_b64.as_bytes())
        .map_err(|e| OutboxError::InvalidEnvelope(format!("payload b64 len: {e:?}")))?;
    let mut payload = vec![0u8; plen];
    let n = b64url_decode(env.payload_b64.as_bytes(), &mut payload)
        .map_err(|e| OutboxError::InvalidEnvelope(format!("payload b64 decode: {e:?}")))?;
    payload.truncate(n);

    let pae = inbox_pae_bytes(&payload)?;
    let mut signers = BTreeSet::new();
    for sig_res in env.signature_iter() {
        let sref = sig_res
            .map_err(|e| OutboxError::InvalidEnvelope(format!("signature entry: {e:?}")))?;
        let alg = AlgorithmId::from_name(sref.alg).ok_or_else(|| {
            OutboxError::SignatureInvalid(format!("unknown algorithm {}", sref.alg))
        })?;
        let slen = b64url_decoded_len(sref.sig_b64.as_bytes())
            .map_err(|e| OutboxError::InvalidEnvelope(format!("sig b64 len: {e:?}")))?;
        let mut sig = vec![0u8; slen];
        let sn = b64url_decode(sref.sig_b64.as_bytes(), &mut sig)
            .map_err(|e| OutboxError::InvalidEnvelope(format!("sig b64 decode: {e:?}")))?;
        sig.truncate(sn);

        let pinned = seat_keys.get(sref.keyid).ok_or_else(|| {
            OutboxError::SignatureInvalid(format!("keyid not pinned: {}", sref.keyid))
        })?;
        if pinned.alg != alg {
            return Err(OutboxError::SignatureInvalid(
                "signature algorithm does not match pinned key".into(),
            ));
        }
        pq::verify(alg, &pinned.public_key, &pae, b"", &sig)
            .map_err(|e| OutboxError::SignatureInvalid(format!("pq verify failed: {e:?}")))?;
        signers.insert(sref.keyid.to_string());
    }
    if signers.is_empty() {
        return Err(OutboxError::SignatureInvalid(
            "envelope carries zero signatures".into(),
        ));
    }

    // Only parse inner payload JSON AFTER cryptographic signature verification succeeds.
    let message = InboxMessageV1::from_canonical_json(&payload)?;
    if let Some(seat) = expected_seat {
        if message.seat != seat {
            return Err(OutboxError::InvalidSeat(format!(
                "envelope seat '{}' does not match outbox ref seat '{seat}'",
                message.seat
            )));
        }
    }
    let digest = pae_sha256(INBOX_PAYLOAD_TYPE, &payload);
    let digest_hex = hex_lower_32(&digest);
    Ok(VerifiedOutboxEnvelope {
        raw_envelope: raw_envelope.to_vec(),
        canonical_payload: payload,
        message,
        pae_sha256: digest,
        pae_sha256_hex: digest_hex,
        signer_keyids: signers,
    })
}

/// Decoupling adapter trait for `qor-verify-core` Wave W1 spine helpers
/// (`dsse_v2`, `jcs_v2`, `kel_v2`, `session_v2`, `anchor_v2`, `verdict_v2`).
///
/// `DefaultVerifyCoreHooks` calls the Wave W1 primitives directly.
pub trait OutboxVerifyCoreHooks {
    /// `dsse_v2` canonical link digest (`SHA-256(PAE)`).
    fn compute_pae_sha256(&self, payload_type: &[u8], payload: &[u8]) -> [u8; 32] {
        pae_sha256(payload_type, payload)
    }

    /// `jcs_v2` strict canonical outbox payload validation.
    fn validate_canonical_payload(&self, raw: &[u8]) -> Result<(), OutboxError> {
        validate_outbox_payload_v2(raw).map_err(|e| OutboxError::NonCanonicalPayload(format!("{e:?}")))
    }

    /// `kel_v2` chain verification + outbox duplicity detection on sender KEL events.
    fn verify_sender_kel(
        &self,
        kel_events: &[&[u8]],
        sender_scid: Option<&str>,
        checked_payload: &[u8],
        tree_sha256: &[u8; 32],
        pae_sha256: &[u8; 32],
    ) -> Result<(), OutboxError> {
        if kel_events.is_empty() {
            return Ok(());
        }
        let kel_seq = InboxMessageV1::from_canonical_json(checked_payload)?.kel_seq;
        let kel_event_sha256 = kel_event_sha256_from_checked(kel_events, checked_payload)?;
        if let Some(scid) = sender_scid {
            bind_outbox_kel_seq(kel_events, scid.as_bytes(), kel_seq).map_err(|e| {
                OutboxError::KelInvalid {
                    verdict: VerdictCode::FailKelDuplicity,
                    detail: format!("KEL bind error: {e:?}"),
                }
            })?;
            let binding = OutboxKelBinding::new(
                scid.as_bytes(),
                kel_seq,
                kel_event_sha256,
                *tree_sha256,
                *pae_sha256,
            )?;
            if detect_outbox_kel_duplicity(&[binding])?.is_some() {
                return Err(OutboxError::KelInvalid {
                    verdict: VerdictCode::FailKelDuplicity,
                    detail: "conflicting KEL events detected at same (scid, seq)".into(),
                });
            }
        } else {
            qor_verify_core::kel_v2::verify_kel_chain(kel_events).map_err(|e| {
                OutboxError::KelInvalid {
                    verdict: VerdictCode::FailKelDuplicity,
                    detail: format!("KEL chain error: {e:?}"),
                }
            })?;
        }
        Ok(())
    }

    /// `session_v2` Merkle fold of an accepted outbox hop.
    fn fold_session_hop(
        &self,
        session: &mut SessionVerifierV2,
        payload: &[u8],
        tree_sha256: &[u8; 32],
    ) -> Result<bool, OutboxError> {
        let (_pae, due) =
            session.fold_outbox_hop(LOUNGE_INBOX_PAYLOAD_TYPE.as_bytes(), payload, tree_sha256)?;
        Ok(due)
    }

    /// `anchor_v2` outbox envelope split-view check.
    fn check_envelope_split_view(
        &self,
        envelopes: &[OutboxEnvelopeSummary],
    ) -> Result<(), OutboxError> {
        check_outbox_split_view(envelopes).map_err(|e| match e {
            OutboxSplitViewError::Conflict(conflict) => OutboxError::EquivocationDetected(Box::new(
                ConflictEvidence {
                    seat: conflict.seat.clone(),
                    verdict: conflict.verdict_code(),
                    reason: format!("split-view {:?}", conflict.kind),
                    first_pae_sha256: hex_lower_32(&conflict.first.pae_sha256),
                    second_pae_sha256: hex_lower_32(&conflict.second.pae_sha256),
                    first_envelope: conflict.first.envelope_bytes.clone(),
                    second_envelope: conflict.second.envelope_bytes.clone(),
                },
            )),
            OutboxSplitViewError::ScanCapExceeded { actual, limit } => OutboxError::Kernel(
                if actual > limit {
                    VerifyError::BufferTooSmall
                } else {
                    VerifyError::SchemaError
                },
            ),
        })
    }

    /// `anchor_v2` C2SP checkpoint cross-check. `expected_origin` MUST be non-empty.
    fn cross_check_checkpoint(
        &self,
        outbox_merkle_root: &[u8; 32],
        expected_tree_size: u64,
        checkpoints: &[String],
        expected_origin: &str,
        witnesses: &[TrustedWitness],
        quorum: usize,
    ) -> Result<OutboxCheckpointStatus, OutboxError> {
        if expected_origin.is_empty() {
            return Err(OutboxError::CheckpointSplitView(
                "expected_origin must be non-empty".into(),
            ));
        }
        if expected_tree_size == 0 {
            return Err(OutboxError::CheckpointSplitView(
                "expected_tree_size must be greater than zero".into(),
            ));
        }
        cross_check_outbox_checkpoint(
            outbox_merkle_root,
            expected_tree_size,
            checkpoints,
            expected_origin,
            witnesses,
            quorum,
        )
        .map_err(|e| OutboxError::CheckpointSplitView(format!("{e:?}")))
    }

    /// `verdict_v2` graded outbox chain verdict (unanchored chains grade
    /// `CryptographicChainValidUnanchored`, never `VerifiedAnchoredPq`).
    fn grade_outbox_chain(
        &self,
        chain_ok: bool,
        anchor: AnchorOutcome,
        hw_witnessed: bool,
        fault: OutboxFault,
    ) -> VerdictCode {
        grade_outbox_chain(chain_ok, anchor, hw_witnessed, fault)
    }
}

/// Default implementation wired directly to Wave W1 `qor-verify-core` APIs.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultVerifyCoreHooks;

impl OutboxVerifyCoreHooks for DefaultVerifyCoreHooks {}

fn parse_hex32_lower(s: &str) -> Result<[u8; 32], OutboxError> {
    if !is_lower_hex64(s) {
        return Err(OutboxError::InvalidPayloadField("sha256"));
    }
    let mut quoted = [0u8; 66];
    quoted[0] = b'"';
    quoted[1..65].copy_from_slice(s.as_bytes());
    quoted[65] = b'"';
    parse_hex_sha256_field(&quoted).map_err(OutboxError::from)
}

/// Populate `prev_pae_sha256` strictly from the checked canonical payload.
fn prev_pae_from_checked_payload(payload: &[u8]) -> Result<[u8; 32], OutboxError> {
    extract_prev_pae_sha256(payload)?
        .ok_or(OutboxError::InvalidPayloadField("prev_pae_sha256"))
}

/// Parse `canonical_payload` and reject any desync with `env.message`.
fn checked_message_from_envelope(
    env: &VerifiedOutboxEnvelope,
) -> Result<InboxMessageV1, OutboxError> {
    let checked = InboxMessageV1::from_canonical_json(&env.canonical_payload)?;
    if checked != env.message {
        return Err(OutboxError::InvalidPayloadField("canonical_payload"));
    }
    Ok(checked)
}

/// Recompute `SHA-256(PAE(canonical_payload))` and bind both stored digest
/// fields to that value.
fn bind_pae_digest_from_checked(
    env: &VerifiedOutboxEnvelope,
) -> Result<[u8; 32], OutboxError> {
    let computed = pae_sha256(INBOX_PAYLOAD_TYPE, &env.canonical_payload);
    if computed != env.pae_sha256 || hex_lower_32(&computed) != env.pae_sha256_hex {
        return Err(OutboxError::InvalidPayloadField("pae_sha256"));
    }
    Ok(computed)
}

/// Populate `kel_event_sha256` from checked KEL events, or from a
/// domain-separated digest of the checked payload `kel_seq` when no KEL
/// events are supplied. Never accepts a caller-supplied digest.
fn kel_event_sha256_from_checked(
    kel_events: &[&[u8]],
    checked_payload: &[u8],
) -> Result<[u8; 32], OutboxError> {
    let kel_seq = InboxMessageV1::from_canonical_json(checked_payload)?.kel_seq;
    if kel_events.is_empty() {
        // Same-kel_seq hops must share a digest when no KEL events are supplied.
        // Mix only the checked payload's kel_seq, never a caller-supplied hash.
        let mut seq_material = Vec::with_capacity(b"qor.outbox.kel.unbound.v1".len() + 8);
        seq_material.extend_from_slice(b"qor.outbox.kel.unbound.v1");
        seq_material.extend_from_slice(&kel_seq.to_be_bytes());
        return Ok(sha256_32(&seq_material));
    }
    let mut canon = [0u8; MAX_KEL_EVENT + 64];
    let mut found: Option<[u8; 32]> = None;
    for ev_json in kel_events {
        let ev = validate_kel_event(ev_json, &mut canon)?;
        let digest = kel_event_digest(ev_json, &mut canon)?;
        if ev.seq == kel_seq {
            if let Some(prev) = found {
                if prev != digest {
                    return Err(OutboxError::KelInvalid {
                        verdict: VerdictCode::FailKelDuplicity,
                        detail: "conflicting KEL events detected at same (scid, seq)".into(),
                    });
                }
            }
            found = Some(digest);
        }
    }
    found.ok_or(OutboxError::KelInvalid {
        verdict: VerdictCode::FailKelDuplicity,
        detail: format!("no checked KEL event at kel_seq {kel_seq}"),
    })
}

fn envelope_summary_from_checked(
    env: &VerifiedOutboxEnvelope,
    kel_events: &[&[u8]],
) -> Result<OutboxEnvelopeSummary, OutboxError> {
    let checked = checked_message_from_envelope(env)?;
    let pae_sha256 = bind_pae_digest_from_checked(env)?;
    let prev_pae_sha256 = prev_pae_from_checked_payload(&env.canonical_payload)?;
    let kel_event_sha256 = kel_event_sha256_from_checked(kel_events, &env.canonical_payload)?;
    let tree_sha256 = parse_hex32_lower(&checked.tree_sha256)?;
    Ok(OutboxEnvelopeSummary {
        seat: checked.seat,
        host_epoch: checked.host_epoch,
        epoch_hop_seq: checked.epoch_hop_seq,
        kel_seq: checked.kel_seq,
        kel_event_sha256,
        prev_pae_sha256,
        tree_sha256,
        pae_sha256,
        envelope_bytes: env.raw_envelope.clone(),
    })
}

/// Forensic dual-envelope conflict record preserved on split-view / equivocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictEvidence {
    pub seat: String,
    pub verdict: VerdictCode,
    pub reason: String,
    pub first_pae_sha256: String,
    pub second_pae_sha256: String,
    pub first_envelope: Vec<u8>,
    pub second_envelope: Vec<u8>,
}

/// Outcome of accepting a verified outbox envelope into `OutboxIngestLog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestOutcome {
    pub seat: String,
    pub pae_sha256: String,
    pub host_epoch: u64,
    pub epoch_hop_seq: u64,
    pub kel_seq: u64,
    pub session_merkle_root: [u8; 32],
    pub verdict: VerdictCode,
}

#[derive(Debug, Clone)]
struct SeatTipState {
    last_pae_sha256: String,
    last_host_epoch: u64,
    last_epoch_hop_seq: u64,
    last_kel_seq: u64,
    /// Map of `(host_epoch, epoch_hop_seq)` -> verified envelope for split-view detection.
    by_slot: BTreeMap<(u64, u64), VerifiedOutboxEnvelope>,
    /// Map of `(kel_seq, head_sha)` -> verified envelope observed for that pair
    /// (tracks `tree_sha256` equivocation across every hop, not just the first hop per `kel_seq`).
    by_kel_head: BTreeMap<(u64, String), VerifiedOutboxEnvelope>,
    /// Ordered history of accepted envelopes for this seat.
    history: Vec<VerifiedOutboxEnvelope>,
}

/// Stateful fail-closed outbox ingest log with per-seat chain continuity,
/// `session_v2` Merkle root folding, permanent post-equivocation seat
/// quarantine, and forensic conflict preservation.
pub struct OutboxIngestLog<H: OutboxVerifyCoreHooks = DefaultVerifyCoreHooks> {
    hooks: H,
    seats: BTreeMap<String, SeatTipState>,
    quarantined_seats: BTreeMap<String, (VerdictCode, String)>,
    seat_sessions: BTreeMap<String, SessionVerifierV2>,
    fold_leaves: Vec<[u8; 32]>,
    summaries: Vec<OutboxEnvelopeSummary>,
    kel_bindings: Vec<OutboxKelBinding>,
    conflicts: Vec<ConflictEvidence>,
}

impl Default for OutboxIngestLog<DefaultVerifyCoreHooks> {
    fn default() -> Self {
        Self::new(DefaultVerifyCoreHooks)
    }
}

impl<H: OutboxVerifyCoreHooks> OutboxIngestLog<H> {
    pub fn new(hooks: H) -> Self {
        Self {
            hooks,
            seats: BTreeMap::new(),
            quarantined_seats: BTreeMap::new(),
            seat_sessions: BTreeMap::new(),
            fold_leaves: Vec::new(),
            summaries: Vec::new(),
            kel_bindings: Vec::new(),
            conflicts: Vec::new(),
        }
    }

    /// Returns all preserved forensic split-view / equivocation conflicts.
    pub fn conflicts(&self) -> &[ConflictEvidence] {
        &self.conflicts
    }

    /// Returns the quarantine verdict for `seat` if it has been quarantined
    /// following an equivocation or rollback conflict.
    pub fn quarantined_verdict(&self, seat: &str) -> Option<VerdictCode> {
        self.quarantined_seats.get(seat).map(|(v, _)| *v)
    }

    /// Returns the current folded `session_v2` Merkle root over all accepted outbox envelopes.
    pub fn session_merkle_root(&self) -> Result<[u8; 32], OutboxError> {
        if self.fold_leaves.is_empty() {
            Ok(empty_root())
        } else {
            merkle_root(&self.fold_leaves).map_err(OutboxError::Kernel)
        }
    }

    /// Number of outbox hops folded into the `session_v2` Merkle accumulator.
    pub fn hop_count(&self) -> u64 {
        self.fold_leaves.len() as u64
    }

    /// Returns the last accepted `pae_sha256` hex for `seat`, if any.
    pub fn seat_tip_pae(&self, seat: &str) -> Option<&str> {
        self.seats.get(seat).map(|s| s.last_pae_sha256.as_str())
    }

    /// Cross-checks optional Layer 3 C2SP checkpoints via
    /// `anchor_v2::cross_check_outbox_checkpoint`.
    ///
    /// `expected_origin` MUST be non-empty whenever checkpoints are presented.
    /// Never inflates to `VerdictCode::VerifiedAnchoredPq` unless a checkpoint
    /// matches this log's `session_merkle_root` AND cryptographic witness
    /// quorum succeeds. Unanchored chains remain
    /// `CryptographicChainValidUnanchored`; forged cosignatures grade
    /// `FailAnchorQuorumUnmet`; split-view checkpoints fail closed.
    pub fn check_checkpoints(
        &self,
        checkpoints: &[String],
        expected_origin: &str,
        witnesses: &[TrustedWitness],
        quorum: usize,
    ) -> Result<VerdictCode, OutboxError> {
        if checkpoints.is_empty() {
            return Ok(self.hooks.grade_outbox_chain(
                true,
                AnchorOutcome::Absent,
                false,
                OutboxFault::None,
            ));
        }
        if expected_origin.is_empty() {
            return Err(OutboxError::CheckpointSplitView(
                "expected_origin must be non-empty".into(),
            ));
        }
        if self.hop_count() == 0 {
            return Err(OutboxError::CheckpointSplitView(
                "anchored grade requires hop_count > 0".into(),
            ));
        }
        let root = self.session_merkle_root()?;
        let status = self.hooks.cross_check_checkpoint(
            &root,
            self.hop_count(),
            checkpoints,
            expected_origin,
            witnesses,
            quorum,
        )?;
        Ok(self.hooks.grade_outbox_chain(
            true,
            status.to_anchor_outcome(),
            false,
            OutboxFault::None,
        ))
    }

    /// Ingests a verified outbox envelope with optional sender KEL events.
    ///
    /// Fails closed on:
    /// - Any seat previously quarantined after equivocation/rollback ->
    ///   `OutboxError::SeatQuarantined`.
    /// - Split-view at the same `(seat, host_epoch, epoch_hop_seq)` with distinct
    ///   `pae_sha256` -> `VerdictCode::FailRollbackDetected` (BOTH envelopes preserved
    ///   and seat permanently quarantined).
    /// - Conflicting `tree_sha256` at the same `(seat, kel_seq, head_sha)` ->
    ///   `VerdictCode::FailKelDuplicity` (BOTH envelopes preserved and seat
    ///   permanently quarantined).
    /// - Non-fast-forward `prev_pae_sha256` rewrite when a seat already has a tip ->
    ///   `VerdictCode::FailRollbackDetected` (BOTH envelopes preserved and seat
    ///   permanently quarantined).
    /// - `(host_epoch, epoch_hop_seq)` or `kel_seq` regression (including `u64::MAX`
    ///   overflow via `checked_add(1)`).
    pub fn ingest(
        &mut self,
        env: VerifiedOutboxEnvelope,
        sender_kel_events: &[&[u8]],
    ) -> Result<IngestOutcome, OutboxError> {
        self.hooks
            .validate_canonical_payload(&env.canonical_payload)?;
        let checked = checked_message_from_envelope(&env)?;
        let pae_sha256 = bind_pae_digest_from_checked(&env)?;
        let seat = checked.seat.clone();

        // 0. Permanent post-equivocation quarantine gate: never accept further
        // envelopes for a seat once equivocation or rollback has been detected.
        if let Some((verdict, reason)) = self.quarantined_seats.get(&seat) {
            return Err(OutboxError::SeatQuarantined {
                seat,
                verdict: *verdict,
                reason: reason.clone(),
            });
        }

        let tree_sha256 = parse_hex32_lower(&checked.tree_sha256)?;
        let checked_prev = prev_pae_from_checked_payload(&env.canonical_payload)?;
        if hex_lower_32(&checked_prev) != checked.prev_pae_sha256 {
            return Err(OutboxError::InvalidPayloadField("prev_pae_sha256"));
        }
        self.hooks.verify_sender_kel(
            sender_kel_events,
            checked.sender_scid.as_deref(),
            &env.canonical_payload,
            &tree_sha256,
            &pae_sha256,
        )?;
        if !self.kel_bindings.is_empty() {
            if let Some(evidence) = detect_outbox_kel_duplicity(&{
                let mut all = self.kel_bindings.clone();
                if let Some(scid) = checked.sender_scid.as_deref() {
                    let digest =
                        kel_event_sha256_from_checked(sender_kel_events, &env.canonical_payload)?;
                    all.push(OutboxKelBinding::new(
                        scid.as_bytes(),
                        checked.kel_seq,
                        digest,
                        tree_sha256,
                        pae_sha256,
                    )?);
                }
                all
            })? {
                return Err(OutboxError::KelInvalid {
                    verdict: VerdictCode::FailKelDuplicity,
                    detail: format!(
                        "outbox KEL duplicity at kel_seq {}",
                        evidence.kel_seq
                    ),
                });
            }
        }

        let slot = (checked.host_epoch, checked.epoch_hop_seq);
        let kel_seq = checked.kel_seq;
        let kel_head_key = (kel_seq, checked.head_sha.clone());

        if let Some(state) = self.seats.get(&seat) {
            // 1. Check same (host_epoch, epoch_hop_seq) split-view equivocation.
            if let Some(existing) = state.by_slot.get(&slot) {
                if existing.pae_sha256_hex == env.pae_sha256_hex {
                    return Err(OutboxError::EpochRegression {
                        seat,
                        last_epoch: state.last_host_epoch,
                        last_hop: state.last_epoch_hop_seq,
                        got_epoch: slot.0,
                        got_hop: slot.1,
                    });
                }
                let reason = format!(
                    "conflicting envelopes at (host_epoch={}, epoch_hop_seq={})",
                    slot.0, slot.1
                );
                let evidence = ConflictEvidence {
                    seat: seat.clone(),
                    verdict: VerdictCode::FailRollbackDetected,
                    reason: reason.clone(),
                    first_pae_sha256: existing.pae_sha256_hex.clone(),
                    second_pae_sha256: env.pae_sha256_hex.clone(),
                    first_envelope: existing.raw_envelope.clone(),
                    second_envelope: env.raw_envelope.clone(),
                };
                self.quarantined_seats
                    .insert(seat, (VerdictCode::FailRollbackDetected, reason));
                self.conflicts.push(evidence.clone());
                return Err(OutboxError::EquivocationDetected(Box::new(evidence)));
            }

            // 2. Check same (seat, kel_seq, head_sha) with distinct tree_sha256 (W1-SC-02).
            if let Some(existing) = state.by_kel_head.get(&kel_head_key) {
                if existing.message.tree_sha256 != checked.tree_sha256 {
                    let reason = format!(
                        "conflicting tree_sha256 at (kel_seq={kel_seq}, head_sha={})",
                        checked.head_sha
                    );
                    let evidence = ConflictEvidence {
                        seat: seat.clone(),
                        verdict: VerdictCode::FailKelDuplicity,
                        reason: reason.clone(),
                        first_pae_sha256: existing.pae_sha256_hex.clone(),
                        second_pae_sha256: env.pae_sha256_hex.clone(),
                        first_envelope: existing.raw_envelope.clone(),
                        second_envelope: env.raw_envelope.clone(),
                    };
                    self.quarantined_seats
                        .insert(seat, (VerdictCode::FailKelDuplicity, reason));
                    self.conflicts.push(evidence.clone());
                    return Err(OutboxError::EquivocationDetected(Box::new(evidence)));
                }
            }

            // 3. Check strictly monotonic (host_epoch, epoch_hop_seq) with checked_add(1).
            let expected_next = if slot.0 == state.last_host_epoch {
                state.last_epoch_hop_seq.checked_add(1) == Some(slot.1)
            } else {
                slot.0 > state.last_host_epoch && slot.1 == 0
            };
            if !expected_next {
                return Err(OutboxError::EpochRegression {
                    seat,
                    last_epoch: state.last_host_epoch,
                    last_hop: state.last_epoch_hop_seq,
                    got_epoch: slot.0,
                    got_hop: slot.1,
                });
            }

            // 4. Check kel_seq monotonicity.
            if kel_seq < state.last_kel_seq {
                return Err(OutboxError::KelSeqRegression {
                    seat,
                    last_kel_seq: state.last_kel_seq,
                    got_kel_seq: kel_seq,
                });
            }

            // 5. Check prev_pae_sha256 hash chain continuity from the checked payload.
            let expected_prev = parse_hex32_lower(&state.last_pae_sha256)?;
            if verify_prev_pae_chain_link(
                LOUNGE_INBOX_PAYLOAD_TYPE.as_bytes(),
                &env.canonical_payload,
                Some(&expected_prev),
            )
            .is_err()
                || checked.prev_pae_sha256 != state.last_pae_sha256
            {
                if let Some(tip) = state.history.last() {
                    if state
                        .history
                        .iter()
                        .any(|h| h.pae_sha256_hex == checked.prev_pae_sha256)
                        || checked.prev_pae_sha256 == GENESIS_PREV_PAE_SHA256
                    {
                        let reason = format!(
                            "forked prev_pae_sha256 {} diverges from tip {}",
                            checked.prev_pae_sha256, state.last_pae_sha256
                        );
                        let evidence = ConflictEvidence {
                            seat: seat.clone(),
                            verdict: VerdictCode::FailRollbackDetected,
                            reason: reason.clone(),
                            first_pae_sha256: tip.pae_sha256_hex.clone(),
                            second_pae_sha256: env.pae_sha256_hex.clone(),
                            first_envelope: tip.raw_envelope.clone(),
                            second_envelope: env.raw_envelope.clone(),
                        };
                        self.quarantined_seats
                            .insert(seat, (VerdictCode::FailRollbackDetected, reason));
                        self.conflicts.push(evidence.clone());
                        return Err(OutboxError::EquivocationDetected(Box::new(evidence)));
                    }
                }
                return Err(OutboxError::ChainBreak {
                    expected: state.last_pae_sha256.clone(),
                    actual: checked.prev_pae_sha256.clone(),
                });
            }
        } else {
            // Genesis envelope for seat: must start at epoch_hop_seq == 0 with GENESIS_PREV_PAE_SHA256.
            if slot.1 != 0 {
                return Err(OutboxError::EpochRegression {
                    seat,
                    last_epoch: 0,
                    last_hop: 0,
                    got_epoch: slot.0,
                    got_hop: slot.1,
                });
            }
            verify_prev_pae_chain_link(
                LOUNGE_INBOX_PAYLOAD_TYPE.as_bytes(),
                &env.canonical_payload,
                None,
            )?;
            if checked.prev_pae_sha256 != GENESIS_PREV_PAE_SHA256 {
                return Err(OutboxError::ChainBreak {
                    expected: GENESIS_PREV_PAE_SHA256.to_string(),
                    actual: checked.prev_pae_sha256.clone(),
                });
            }
        }

        let summary = envelope_summary_from_checked(&env, sender_kel_events)?;
        let mut observed = self.summaries.clone();
        observed.push(summary.clone());
        if let Err(err) = self.hooks.check_envelope_split_view(&observed) {
            if let OutboxError::EquivocationDetected(evidence) = err {
                self.quarantined_seats
                    .insert(seat.clone(), (evidence.verdict, evidence.reason.clone()));
                self.conflicts.push((*evidence).clone());
                return Err(OutboxError::EquivocationDetected(evidence));
            }
            return Err(err);
        }

        // Fold into the per-seat session_v2 Merkle accumulator via fold_outbox_hop.
        {
            let session = self
                .seat_sessions
                .entry(seat.clone())
                .or_default();
            self.hooks
                .fold_session_hop(session, &env.canonical_payload, &tree_sha256)?;
        }
        let leaf = outbox_fold_digest(
            &pae_sha256,
            checked.host_epoch,
            checked.epoch_hop_seq,
            &tree_sha256,
        );
        self.fold_leaves.push(leaf);
        let merkle_root_now = self.session_merkle_root()?;
        let pae_hex = hex_lower_32(&pae_sha256);

        if let Some(scid) = checked.sender_scid.as_deref() {
            self.kel_bindings.push(OutboxKelBinding::new(
                scid.as_bytes(),
                checked.kel_seq,
                summary.kel_event_sha256,
                tree_sha256,
                pae_sha256,
            )?);
        }
        self.summaries.push(summary);

        let state = self.seats.entry(seat.clone()).or_insert_with(|| SeatTipState {
            last_pae_sha256: String::new(),
            last_host_epoch: 0,
            last_epoch_hop_seq: 0,
            last_kel_seq: 0,
            by_slot: BTreeMap::new(),
            by_kel_head: BTreeMap::new(),
            history: Vec::new(),
        });
        state.last_pae_sha256 = pae_hex.clone();
        state.last_host_epoch = slot.0;
        state.last_epoch_hop_seq = slot.1;
        state.last_kel_seq = kel_seq;
        state.by_slot.insert(slot, env.clone());
        state.by_kel_head.entry(kel_head_key).or_insert_with(|| env.clone());
        state.history.push(env);

        Ok(IngestOutcome {
            seat,
            pae_sha256: pae_hex,
            host_epoch: slot.0,
            epoch_hop_seq: slot.1,
            kel_seq,
            session_merkle_root: merkle_root_now,
            verdict: self.hooks.grade_outbox_chain(
                true,
                AnchorOutcome::Absent,
                false,
                OutboxFault::None,
            ),
        })
    }

    /// Explicitly records a force-push / split-view conflict between two
    /// verified envelopes observed on the same seat ref (e.g. non-fast-forward
    /// ref update detected during zero-checkout Git fetch) and permanently
    /// quarantines the seat.
    pub fn record_split_view_conflict(
        &mut self,
        first: VerifiedOutboxEnvelope,
        second: VerifiedOutboxEnvelope,
        verdict: VerdictCode,
        reason: impl Into<String>,
    ) -> OutboxError {
        let reason_str = reason.into();
        let seat = first.message.seat.clone();
        let evidence = ConflictEvidence {
            seat: seat.clone(),
            verdict,
            reason: reason_str.clone(),
            first_pae_sha256: first.pae_sha256_hex,
            second_pae_sha256: second.pae_sha256_hex,
            first_envelope: first.raw_envelope,
            second_envelope: second.raw_envelope,
        };
        self.quarantined_seats.insert(seat, (verdict, reason_str));
        self.conflicts.push(evidence.clone());
        OutboxError::EquivocationDetected(Box::new(evidence))
    }
}

#[cfg(test)]
mod envelope_bind_tests {
    use super::*;
    use crate::PinnedKey;
    use ed25519_dalek::{Signer, SigningKey};
    use qor_verify_core::anchor_v2::{
        b64_encode, compute_key_id, ed25519_cosigned_message, TrustedWitness, SIG_TYPE_ED25519,
    };
    use qor_verify_core::verdict_v2::VerdictCode;

    const HEAD_SHA: &str = "4dd5ca58a7536ced3963786684f5824effaeb298";
    const TREE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const BODY_SHA: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn signed_genesis() -> (VerifiedOutboxEnvelope, BTreeMap<String, PinnedKey>) {
        let sk = SigningKey::from_bytes(&[0x44; 32]);
        let mut keys = BTreeMap::new();
        keys.insert(
            "kid-bind".to_string(),
            PinnedKey {
                alg: AlgorithmId::Ed25519Strict,
                public_key: sk.verifying_key().to_bytes().to_vec(),
            },
        );
        let msg = InboxMessageV1 {
            seat: "SEAT-A".to_string(),
            recipient_seat: "SEAT-B".to_string(),
            message_kind: "HANDOFF".to_string(),
            prev_pae_sha256: GENESIS_PREV_PAE_SHA256.to_string(),
            host_epoch: 1,
            epoch_hop_seq: 0,
            kel_seq: 0,
            head_sha: HEAD_SHA.to_string(),
            tree_sha256: TREE_SHA.to_string(),
            body_sha256: BODY_SHA.to_string(),
            blob_refs: Vec::new(),
            sender_scid: Some("scid:seat-a:v2".to_string()),
            witnessed_taints: Vec::new(),
        };
        let payload = msg.to_canonical_json().unwrap();
        let pae = inbox_pae_bytes(&payload).unwrap();
        let sig = sk.sign(&pae).to_bytes();
        let raw = build_dsse_envelope(&payload, AlgorithmId::Ed25519Strict, "kid-bind", &sig).unwrap();
        let env = verify_outbox_envelope(&raw, &keys, Some("SEAT-A")).unwrap();
        (env, keys)
    }

    fn assert_cannot_anchor(log: &OutboxIngestLog) {
        assert_eq!(log.hop_count(), 0);
        let origin = "qorhub.dev/log/v2";
        let sk = SigningKey::from_bytes(&[0x5a; 32]);
        let pk = sk.verifying_key().to_bytes().to_vec();
        let witness = TrustedWitness {
            key_name: "witness-ed-bind".to_string(),
            sig_type: SIG_TYPE_ED25519,
            public_key: pk.clone(),
        };
        let root = log.session_merkle_root().unwrap();
        let body_text = format!("{origin}\n0\n{}\n", b64_encode(&root));
        let ts = 1_798_000_000u64;
        let sig = sk.sign(&ed25519_cosigned_message(ts, &body_text)).to_bytes();
        let kid = compute_key_id(&witness.key_name, SIG_TYPE_ED25519, &pk).unwrap();
        let mut blob = Vec::with_capacity(4 + 8 + 64);
        blob.extend_from_slice(&kid);
        blob.extend_from_slice(&ts.to_be_bytes());
        blob.extend_from_slice(&sig);
        let cp = format!("{body_text}\u{2014} {} {}\n", witness.key_name, b64_encode(&blob));
        let graded = log.check_checkpoints(std::slice::from_ref(&cp), origin, &[witness], 1);
        assert!(
            !matches!(graded, Ok(VerdictCode::VerifiedAnchoredPq)),
            "desynced envelope must not grade anchored, got {graded:?}"
        );
    }

    #[test]
    fn desynced_verified_envelope_message_fails_closed() {
        let (mut env, _) = signed_genesis();
        env.message.kel_seq = 9;
        env.message.host_epoch = 7;
        let mut log = OutboxIngestLog::default();
        assert_eq!(
            log.ingest(env, &[]),
            Err(OutboxError::InvalidPayloadField("canonical_payload"))
        );
        assert_cannot_anchor(&log);
    }

    #[test]
    fn desynced_pae_digest_or_hex_fails_closed_on_ingest() {
        let (mut env_bytes, _) = signed_genesis();
        env_bytes.pae_sha256 = [0x11; 32];
        let mut log = OutboxIngestLog::default();
        assert_eq!(
            log.ingest(env_bytes, &[]),
            Err(OutboxError::InvalidPayloadField("pae_sha256"))
        );
        assert_cannot_anchor(&log);

        let (mut env_hex, _) = signed_genesis();
        env_hex.pae_sha256_hex =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
        let mut log = OutboxIngestLog::default();
        assert_eq!(
            log.ingest(env_hex, &[]),
            Err(OutboxError::InvalidPayloadField("pae_sha256"))
        );
        assert_cannot_anchor(&log);
    }
}
