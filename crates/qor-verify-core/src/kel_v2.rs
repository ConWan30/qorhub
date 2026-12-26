//! `qorhub.kel.v2` — post-quantum Key Event Log verifier (QorHub v2 §6.1).
//!
//! Structural validation of `inception`/`rotation`/`interaction`/`recovery`
//! events (KERI `next_key_digests` pre-rotation commitments, `did:webvh`
//! `scid`, `slh-dsa-sha2-192s` recovery keys), canonical event digests
//! (`SHA-256(canonicalize(event))`), chain linkage, and offline duplicity
//! detection: two valid events sharing `(scid, seq)` with divergent
//! canonical digests constitute fraud-certificate evidence
//! (`FAIL_KEL_DUPLICITY`).
//!
//! Zero-heap, `no_alloc`-compatible: every function operates on slices +
//! caller-provided scratch buffers.

use core::str;

use crate::alg::AlgorithmId;
use crate::dsse_v2::{b64url_decode, b64url_decoded_len};
use crate::error::VerifyError;
use crate::jcs_v2::{canonicalize_v2_into, find_field_v2, FieldStatus};
use sha2::{Digest, Sha256};

pub const KEL_SCHEMA: &str = "qorhub.kel.v2";
/// Maximum canonical KEL event size accepted by this verifier.
pub const MAX_KEL_EVENT: usize = 8192;
/// Maximum events inspected by `detect_kel_duplicity` / `verify_kel_chain`.
pub const MAX_KEL_EVENTS: usize = 64;
/// Maximum `scid` length retained for duplicity comparison.
pub const MAX_SCID: usize = 128;

/// Algorithms permitted in `current_keys` (spec §6.1 registry subset).
const KEL_ALGORITHMS: [AlgorithmId; 5] = [
    AlgorithmId::MlDsa65Ed25519Rfc10073,
    AlgorithmId::MlDsa65,
    AlgorithmId::MlDsa87,
    AlgorithmId::SlhDsaSha2_192s,
    AlgorithmId::Ed25519Strict,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KelEventType {
    Inception,
    Rotation,
    Interaction,
    Recovery,
}

/// Owned header fields of a validated `qorhub.kel.v2` event; `canon_len`
/// is the canonical byte length produced during validation.
pub struct KelEvent {
    pub scid: [u8; MAX_SCID],
    pub scid_len: usize,
    pub event_type: KelEventType,
    pub seq: u64,
    pub prev_event_sha256: [u8; 32],
    pub anchor_policy_sha256: Option<[u8; 32]>,
    pub canon_len: usize,
}

fn sha256_hex(v: &[u8]) -> Result<[u8; 32], VerifyError> {
    // `v` is a quoted JSON string slice: "<64 lowercase hex>".
    if v.len() != 66 || v[0] != b'"' || v[66 - 1] != b'"' {
        return Err(VerifyError::SchemaError);
    }
    let body = &v[1..65];
    if !body.iter().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err(VerifyError::SchemaError);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(core::str::from_utf8(&body[2 * i..2 * i + 2])
            .map_err(|_| VerifyError::SchemaError)?, 16)
            .map_err(|_| VerifyError::SchemaError)?;
    }
    Ok(out)
}

fn quoted_eq(v: &[u8], want: &str) -> bool {
    v.len() == want.len() + 2 && v[0] == b'"' && v[v.len() - 1] == b'"'
        && &v[1..v.len() - 1] == want.as_bytes()
}

fn json_str_body(v: &[u8]) -> Result<&[u8], VerifyError> {
    if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' {
        Ok(&v[1..v.len() - 1])
    } else {
        Err(VerifyError::SchemaError)
    }
}

fn field<'a>(canon: &'a [u8], name: &str) -> Result<FieldStatus<'a>, VerifyError> {
    find_field_v2(canon, name)
}

fn required<'a>(canon: &'a [u8], name: &str) -> Result<&'a [u8], VerifyError> {
    match field(canon, name)? {
        FieldStatus::Present(v) => Ok(v),
        _ => Err(VerifyError::SchemaError),
    }
}

/// Positive base-10 string (`^(0|[1-9][0-9]*)$`, but "0" rejected as a
/// threshold) parsed to u64.
fn positive_base10_str(v: &[u8]) -> Result<u64, VerifyError> {
    let body = json_str_body(v)?;
    if body.is_empty()
        || (body[0] == b'0' && body.len() > 1)
        || !body.iter().all(|b| b.is_ascii_digit())
    {
        return Err(VerifyError::SchemaError);
    }
    let s = str::from_utf8(body).map_err(|_| VerifyError::SchemaError)?;
    let n: u64 = s.parse().map_err(|_| VerifyError::SchemaError)?;
    if n == 0 { return Err(VerifyError::SchemaError); }
    Ok(n)
}

/// Iterate `current_keys` object entries; each must carry a registered
/// `alg` and a canonical base64url public key whose decoded length matches
/// that algorithm. Dummy or non-decodable keys fail closed.
fn check_current_keys(arr: &[u8]) -> Result<usize, VerifyError> {
    if arr.len() < 2 || arr[0] != b'[' { return Err(VerifyError::SchemaError); }
    let mut count = 0usize;
    let mut pos = 1usize;
    while pos < arr.len() && arr[pos] != b']' {
        let start = pos;
        // Object entry — find its matching close brace (strings may
        // contain escapes; entries here are flat scalar objects).
        if arr[pos] != b'{' { return Err(VerifyError::SchemaError); }
        let mut depth = 0i32;
        let mut in_str = false;
        let mut esc = false;
        let mut end = pos;
        for (i, &b) in arr.iter().enumerate().skip(pos) {
            if esc { esc = false; continue; }
            if in_str {
                if b == b'\\' { esc = true; } else if b == b'"' { in_str = false; }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 { end = i + 1; break; }
                }
                b'[' => depth += 1,
                b']' => depth -= 1,
                _ => {}
            }
            if i + 1 == arr.len() { return Err(VerifyError::SchemaError); }
        }
        if end <= start { return Err(VerifyError::SchemaError); }
        let obj = &arr[start..end];
        let alg = match field(obj, "alg")? {
            FieldStatus::Present(v) => {
                let body = json_str_body(v)?;
                let name = str::from_utf8(body).map_err(|_| VerifyError::SchemaError)?;
                AlgorithmId::from_name(name).filter(|a| KEL_ALGORITHMS.contains(a))
            }
            _ => None,
        };
        let Some(alg) = alg else { return Err(VerifyError::SchemaError); };
        match field(obj, "pub_b64u")? {
            FieldStatus::Present(v) => {
                let body = json_str_body(v)?;
                if body.is_empty() { return Err(VerifyError::SchemaError); }
                let need = b64url_decoded_len(body).map_err(|_| VerifyError::SchemaError)?;
                if need != alg.pk_len() { return Err(VerifyError::SchemaError); }
                let mut pk = [0u8; 2592];
                let n = b64url_decode(body, &mut pk).map_err(|_| VerifyError::SchemaError)?;
                if n != alg.pk_len() { return Err(VerifyError::SchemaError); }
            }
            _ => return Err(VerifyError::SchemaError),
        }
        count += 1;
        pos = end;
        if pos < arr.len() && arr[pos] == b',' { pos += 1; }
    }
    if count == 0 { return Err(VerifyError::SchemaError); }
    Ok(count)
}

/// Iterate `next_key_digests` string entries; each must be
/// `"sha256:<64 lowercase hex>"` (pre-rotation commitment).
fn check_next_key_digests(arr: &[u8]) -> Result<usize, VerifyError> {
    if arr.len() < 2 || arr[0] != b'[' { return Err(VerifyError::SchemaError); }
    let mut count = 0usize;
    let mut pos = 1usize;
    while pos < arr.len() && arr[pos] != b']' {
        let end = arr[pos..]
            .iter()
            .position(|&b| b == b',' || b == b']')
            .map(|d| pos + d)
            .unwrap_or(arr.len());
        let v = &arr[pos..end];
        let body = json_str_body(v)?;
        if body.len() != 7 + 64
            || !body.starts_with(b"sha256:")
            || !body[7..].iter().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(VerifyError::SchemaError);
        }
        count += 1;
        pos = if end < arr.len() && arr[end] == b',' { end + 1 } else { end };
    }
    if count == 0 { return Err(VerifyError::SchemaError); }
    Ok(count)
}

/// Canonicalize `json` into `canon` (must be `>= json.len()`), run all
/// `qorhub.kel.v2` structural checks, and return the owned header.
/// `Err(VerifyError::SchemaError)` (or a JCS-v2 code) = structurally
/// invalid — callers map to `FAIL_KEL_DUPLICITY` in chain context.
pub fn validate_kel_event(json: &[u8], canon: &mut [u8]) -> Result<KelEvent, VerifyError> {
    if json.len() > MAX_KEL_EVENT { return Err(VerifyError::SchemaError); }
    let n = canonicalize_v2_into(json, canon)?;
    let canon = &canon[..n];

    match field(canon, "schema")? {
        FieldStatus::Present(v) if quoted_eq(v, KEL_SCHEMA) => {}
        _ => return Err(VerifyError::SchemaError),
    }
    let event_type = match field(canon, "event_type")? {
        FieldStatus::Present(v) if quoted_eq(v, "inception") => KelEventType::Inception,
        FieldStatus::Present(v) if quoted_eq(v, "rotation") => KelEventType::Rotation,
        FieldStatus::Present(v) if quoted_eq(v, "interaction") => KelEventType::Interaction,
        FieldStatus::Present(v) if quoted_eq(v, "recovery") => KelEventType::Recovery,
        _ => return Err(VerifyError::SchemaError),
    };
    let seq: u64 = match field(canon, "seq")? {
        FieldStatus::Present(v) => str::from_utf8(v)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(VerifyError::SchemaError)?,
        _ => return Err(VerifyError::SchemaError),
    };
    let prev = sha256_hex(required(canon, "prev_event_sha256")?)?;
    match event_type {
        KelEventType::Inception => {
            if seq != 0 || prev != [0u8; 32] { return Err(VerifyError::SchemaError); }
        }
        _ => {
            if seq == 0 { return Err(VerifyError::SchemaError); }
        }
    }
    let scid = json_str_body(required(canon, "scid")?)?;
    if scid.is_empty() || scid.len() > MAX_SCID { return Err(VerifyError::SchemaError); }
    positive_base10_str(required(canon, "current_threshold")?)?;
    positive_base10_str(required(canon, "next_threshold")?)?;
    check_current_keys(required(canon, "current_keys")?)?;
    check_next_key_digests(required(canon, "next_key_digests")?)?;
    let anchor_policy_sha256 = match field(canon, "anchor_policy_sha256")? {
        FieldStatus::Present(v) => Some(sha256_hex(v)?),
        FieldStatus::Absent => None,
        FieldStatus::Null => return Err(VerifyError::SchemaError),
    };
    let mut scid_buf = [0u8; MAX_SCID];
    scid_buf[..scid.len()].copy_from_slice(scid);
    Ok(KelEvent {
        scid: scid_buf,
        scid_len: scid.len(),
        event_type,
        seq,
        prev_event_sha256: prev,
        anchor_policy_sha256,
        canon_len: n,
    })
}

/// `SHA-256(canonicalize(event))` — the digest that anchors duplicity
/// and `prev_event_sha256` links. `canon` scratch must be `>= json.len()`.
pub fn kel_event_digest(json: &[u8], canon: &mut [u8]) -> Result<[u8; 32], VerifyError> {
    let ev = validate_kel_event(json, canon)?;
    Ok(Sha256::digest(&canon[..ev.canon_len]).into())
}

struct KelSeen {
    scid: [u8; MAX_SCID],
    scid_len: usize,
    seq: u64,
    digest: [u8; 32],
}

/// `true` iff two valid events share `(scid, seq)` with distinct
/// canonical digests (`FAIL_KEL_DUPLICITY` evidence). Invalid events are
/// `Err` (also mapped to `FAIL_KEL_DUPLICITY` upstream).
pub fn detect_kel_duplicity(events: &[&[u8]]) -> Result<bool, VerifyError> {
    if events.len() > MAX_KEL_EVENTS { return Err(VerifyError::BufferTooSmall); }
    let mut seen: [Option<KelSeen>; MAX_KEL_EVENTS] = core::array::from_fn(|_| None);
    let mut canon = [0u8; MAX_KEL_EVENT + 64];
    for (i, ev_json) in events.iter().enumerate() {
        let ev = validate_kel_event(ev_json, &mut canon)?;
        let digest: [u8; 32] = Sha256::digest(&canon[..ev.canon_len]).into();
        for s in seen[..i].iter().flatten() {
            if s.scid[..s.scid_len] == ev.scid[..ev.scid_len]
                && s.seq == ev.seq
                && s.digest != digest
            {
                return Ok(true);
            }
        }
        seen[i] = Some(KelSeen {
            scid: ev.scid,
            scid_len: ev.scid_len,
            seq: ev.seq,
            digest,
        });
    }
    Ok(false)
}

/// Strict chain check over an ordered event list: every event must
/// validate, `seq` must be `prev_seq + 1`, and `prev_event_sha256` must
/// equal the prior event's canonical digest. Any break is `Err` (mapped
/// to `FAIL_KEL_DUPLICITY` upstream).
pub fn verify_kel_chain(events: &[&[u8]]) -> Result<(), VerifyError> {
    if events.is_empty() || events.len() > MAX_KEL_EVENTS {
        return Err(VerifyError::SchemaError);
    }
    let mut canon = [0u8; MAX_KEL_EVENT + 64];
    let mut prev_seq: Option<u64> = None;
    let mut prev_digest = [0u8; 32];
    for ev_json in events {
        let ev = validate_kel_event(ev_json, &mut canon)?;
        let digest: [u8; 32] = Sha256::digest(&canon[..ev.canon_len]).into();
        if let Some(ps) = prev_seq {
            if ev.seq != ps + 1 { return Err(VerifyError::SeqGap); }
            if ev.prev_event_sha256 != prev_digest {
                return Err(VerifyError::PrevHashMismatch);
            }
        } else if ev.event_type != KelEventType::Inception {
            return Err(VerifyError::SchemaError);
        }
        prev_seq = Some(ev.seq);
        prev_digest = digest;
    }
    Ok(())
}

/// Maximum observations accepted by `detect_outbox_kel_duplicity`.
pub const MAX_KEL_DUPLICITY_SCAN: usize = 256;

/// Fixed-size outbox observation bound to a seat's `scid`, `kel_seq`,
/// and canonical `kel_event_sha256` digest for duplicity checks during
/// outbox ingest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutboxKelBinding {
    pub scid: [u8; MAX_SCID],
    scid_len: usize,
    pub kel_seq: u64,
    /// Canonical `SHA-256(canonicalize(kel_event))` at `kel_seq`.
    pub kel_event_sha256: [u8; 32],
    pub tree_sha256: [u8; 32],
    pub pae_sha256: [u8; 32],
}

impl OutboxKelBinding {
    /// Construct an `OutboxKelBinding` from a seat/controller `scid`
    /// slice. Rejects empty or oversized (`> MAX_SCID`) identifiers.
    pub fn new(
        scid: &[u8],
        kel_seq: u64,
        kel_event_sha256: [u8; 32],
        tree_sha256: [u8; 32],
        pae_sha256: [u8; 32],
    ) -> Result<Self, VerifyError> {
        if scid.is_empty() || scid.len() > MAX_SCID {
            return Err(VerifyError::SchemaError);
        }
        let mut buf = [0u8; MAX_SCID];
        buf[..scid.len()].copy_from_slice(scid);
        Ok(Self {
            scid: buf,
            scid_len: scid.len(),
            kel_seq,
            kel_event_sha256,
            tree_sha256,
            pae_sha256,
        })
    }

    pub fn scid_len(&self) -> usize {
        self.scid_len.min(MAX_SCID)
    }

    pub fn scid_bytes(&self) -> &[u8] {
        &self.scid[..self.scid_len.min(MAX_SCID)]
    }
}

/// Dual-envelope conflict evidence preserved when two outbox envelopes
/// claim the same `(scid, kel_seq)` with distinct `kel_event_sha256`
/// digests (mapped to `VerdictCode::FailKelDuplicity`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KelDuplicityEvidence {
    pub scid: [u8; MAX_SCID],
    scid_len: usize,
    pub kel_seq: u64,
    pub first_kel_event_sha256: [u8; 32],
    pub second_kel_event_sha256: [u8; 32],
    pub first_tree_sha256: [u8; 32],
    pub second_tree_sha256: [u8; 32],
    pub first_pae_sha256: [u8; 32],
    pub second_pae_sha256: [u8; 32],
}

impl KelDuplicityEvidence {
    pub fn scid_len(&self) -> usize {
        self.scid_len.min(MAX_SCID)
    }

    pub fn scid_bytes(&self) -> &[u8] {
        &self.scid[..self.scid_len.min(MAX_SCID)]
    }
}

/// Bind an outbox envelope's `(outbox_scid, outbox_kel_seq)` against a
/// controller's `qorhub.kel.v2` event list (supporting Tier A inception
/// and Tier B pre-rotation promotion). Runs `detect_kel_duplicity` and
/// `verify_kel_chain` first, then confirms `scid` matches every event
/// and `outbox_kel_seq <= tip_seq`. Returns the chain's tip `seq`.
pub fn bind_outbox_kel_seq(
    kel_events: &[&[u8]],
    outbox_scid: &[u8],
    outbox_kel_seq: u64,
) -> Result<u64, VerifyError> {
    if outbox_scid.is_empty() || outbox_scid.len() > MAX_SCID {
        return Err(VerifyError::SchemaError);
    }
    if detect_kel_duplicity(kel_events)? {
        return Err(VerifyError::PrevHashMismatch);
    }
    verify_kel_chain(kel_events)?;
    let mut canon = [0u8; MAX_KEL_EVENT + 64];
    let mut tip_seq = 0u64;
    for ev_json in kel_events {
        let ev = validate_kel_event(ev_json, &mut canon)?;
        if &ev.scid[..ev.scid_len] != outbox_scid {
            return Err(VerifyError::RoleKeyMismatch);
        }
        tip_seq = ev.seq;
    }
    if outbox_kel_seq > tip_seq {
        return Err(VerifyError::SeqGap);
    }
    Ok(tip_seq)
}

/// Detect KEL equivocation across outbox observations bound to
/// `(scid, kel_seq)`: returns `Some(KelDuplicityEvidence)` ONLY when two
/// observations share `(scid, kel_seq)` with distinct `kel_event_sha256`
/// digests, preserving both envelopes' digests as evidence. Multiple
/// consecutive valid outbox messages under the same active key share
/// `(scid, kel_seq, kel_event_sha256)` and return `Ok(None)`.
///
/// Rejects slices exceeding `MAX_KEL_DUPLICITY_SCAN` with `BufferTooSmall`.
pub fn detect_outbox_kel_duplicity(
    observations: &[OutboxKelBinding],
) -> Result<Option<KelDuplicityEvidence>, VerifyError> {
    if observations.len() > MAX_KEL_DUPLICITY_SCAN {
        return Err(VerifyError::BufferTooSmall);
    }
    for obs in observations {
        if obs.scid_len == 0 || obs.scid_len > MAX_SCID {
            return Err(VerifyError::SchemaError);
        }
    }
    #[cfg(feature = "alloc")]
    {
        let mut seen: alloc::collections::BTreeMap<(&[u8], u64), &OutboxKelBinding> =
            alloc::collections::BTreeMap::new();
        for b in observations {
            let key = (b.scid_bytes(), b.kel_seq);
            if let Some(&a) = seen.get(&key) {
                if a.kel_event_sha256 != b.kel_event_sha256 {
                    return Ok(Some(KelDuplicityEvidence {
                        scid: a.scid,
                        scid_len: a.scid_len.min(MAX_SCID),
                        kel_seq: a.kel_seq,
                        first_kel_event_sha256: a.kel_event_sha256,
                        second_kel_event_sha256: b.kel_event_sha256,
                        first_tree_sha256: a.tree_sha256,
                        second_tree_sha256: b.tree_sha256,
                        first_pae_sha256: a.pae_sha256,
                        second_pae_sha256: b.pae_sha256,
                    }));
                }
            } else {
                seen.insert(key, b);
            }
        }
        Ok(None)
    }
    #[cfg(not(feature = "alloc"))]
    {
        for (i, a) in observations.iter().enumerate() {
            for b in &observations[i + 1..] {
                if a.scid_bytes() == b.scid_bytes()
                    && a.kel_seq == b.kel_seq
                    && a.kel_event_sha256 != b.kel_event_sha256
                {
                    return Ok(Some(KelDuplicityEvidence {
                        scid: a.scid,
                        scid_len: a.scid_len.min(MAX_SCID),
                        kel_seq: a.kel_seq,
                        first_kel_event_sha256: a.kel_event_sha256,
                        second_kel_event_sha256: b.kel_event_sha256,
                        first_tree_sha256: a.tree_sha256,
                        second_tree_sha256: b.tree_sha256,
                        first_pae_sha256: a.pae_sha256,
                        second_pae_sha256: b.pae_sha256,
                    }));
                }
            }
        }
        Ok(None)
    }
}
