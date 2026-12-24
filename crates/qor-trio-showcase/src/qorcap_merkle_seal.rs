//! QorCap `manifest.jsonl` + `inputs.jsonl` → `qor.session.v2` seal.
//!
//! Each canonical capture-chain line (one 60 FPS fMP4 segment or one
//! 1 kHz DualSense Edge HID chunk record) folds into the kernel
//! `SessionVerifierV2` as a DSSE PAE leaf digest — lifting streams past
//! the legacy 16-entry / 64 KiB cap (e.g. Match #220105's 878 video
//! segments + 640 HID chunks).
//!
//! Scope note (Round-2 clarification): the kernel supplies every
//! Merkle building block — `merkle_leaf` / `merkle_node` hashing and
//! the O(log n) streaming root accumulator (`MerkleStack` /
//! `merkle_root` via `SessionVerifierV2`). The kernel ships no
//! audit-path implementation; the only other fold in the workspace is
//! Layer-3 `qor-anchor::rekor_v2::rfc6962_root`, which is not reused
//! so this showcase stays dependent on the Layer-1 kernel alone.
//! `inclusion_path` (§2.1.1 path generation) and `check_inclusion`
//! (§2.1.4.2 fold + exact-boundary check) are composed here strictly
//! from the kernel primitives; no new hashing logic lives here.

use qor_verify_core::dsse_v2::pae_sha256;
use qor_verify_core::jcs::{decode_hex, parse_strict, Value};
use qor_verify_core::jcs_v2::validate_v2;
use qor_verify_core::merkle_v2::{merkle_leaf, merkle_node, merkle_root};
use qor_verify_core::session_v2::SessionVerifierV2;
use qor_verify_core::VerifyError;

/// DSSE payload type for one canonical QorCap chain line.
pub const QORCAP_ENTRY_PAYLOAD_TYPE: &[u8] = b"application/vnd.qorcap.entry.v1+json";

const ENTRY_KEYS: &[&str] = &["content_sha256", "controller", "index", "kind"];
const KIND_FMP4_SEGMENT: &str = "fmp4_segment";
const KIND_HID_CHUNK: &str = "hid_chunk";
/// Only DualSense Edge capture is in scope — a plain DualSense is never
/// emitted or accepted here.
const CONTROLLER_DUALSENSE_EDGE: &str = "dualsense_edge";

/// QorCap stream kinds folded into a session seal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryKind {
    Fmp4Segment,
    HidChunk,
}

impl EntryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fmp4Segment => KIND_FMP4_SEGMENT,
            Self::HidChunk => KIND_HID_CHUNK,
        }
    }
}

/// One parsed canonical entry line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QorcapEntry {
    pub kind: EntryKind,
    pub index: u64,
    pub content_sha256: [u8; 32],
}

fn hex_digest32(v: Option<&Value>) -> Result<[u8; 32], VerifyError> {
    let s = v.and_then(Value::as_str).ok_or(VerifyError::ManifestSchemaInvalid)?;
    let b = decode_hex(s, 32).ok_or(VerifyError::ManifestSchemaInvalid)?;
    b.try_into().map_err(|_| VerifyError::ManifestSchemaInvalid)
}

fn dec_u64(v: Option<&Value>) -> Result<u64, VerifyError> {
    let s = v.and_then(Value::as_str).ok_or(VerifyError::ManifestSchemaInvalid)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VerifyError::ManifestSchemaInvalid);
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(VerifyError::ManifestSchemaInvalid);
    }
    s.parse::<u64>().map_err(|_| VerifyError::ManifestSchemaInvalid)
}

/// Strictly parse one canonical capture line:
/// `{"content_sha256":"<64hex>","index":"<dec>","kind":"fmp4_segment"}`
/// or `{"...","controller":"dualsense_edge","kind":"hid_chunk"}`.
/// Fails closed on unknown keys, non-canonical JSON, bad digests, or a
/// controller other than `dualsense_edge`.
pub fn parse_entry(line: &[u8]) -> Result<QorcapEntry, VerifyError> {
    validate_v2(line)?;
    let root = parse_strict(line)?;
    let Value::Object(rows) = &root else {
        return Err(VerifyError::ManifestSchemaInvalid);
    };
    if rows.iter().any(|(k, _)| !ENTRY_KEYS.contains(&k.as_str())) {
        return Err(VerifyError::ManifestSchemaInvalid);
    }
    let kind = match root.get("kind").and_then(Value::as_str) {
        Some(KIND_FMP4_SEGMENT) => EntryKind::Fmp4Segment,
        Some(KIND_HID_CHUNK) => EntryKind::HidChunk,
        _ => return Err(VerifyError::ManifestSchemaInvalid),
    };
    let index = dec_u64(root.get("index"))?;
    let content_sha256 = hex_digest32(root.get("content_sha256"))?;
    match root.get("controller") {
        None => {}
        Some(Value::String(s)) if s == CONTROLLER_DUALSENSE_EDGE => {}
        _ => return Err(VerifyError::ManifestSchemaInvalid),
    }
    Ok(QorcapEntry { kind, index, content_sha256 })
}

/// Compiled stream state: the leaf PAE digests (in ingest order), the
/// RFC 6962 root, and the hop count — exactly what a `qor.session.v2`
/// closing seal commits to.
#[derive(Clone, Debug)]
pub struct QorcapSessionSeal {
    pub leaf_digests: Vec<[u8; 32]>,
    pub root: [u8; 32],
    pub hop_count: u64,
}

/// Parse every line, then stream each entry's PAE digest into the
/// kernel session verifier. Digest order is ingest order; the kernel
/// `MerkleStack` accumulator holds only O(log n) subtree fronts. The
/// returned `leaf_digests` vector is separate O(n) showcase storage
/// kept so sampled-leaf audit paths can be generated — the committed
/// seal state itself stays O(log n) (`root` + `hop_count`).
pub fn compile_entries(lines: &[&[u8]]) -> Result<QorcapSessionSeal, VerifyError> {
    let mut sv = SessionVerifierV2::new();
    let mut digests = Vec::with_capacity(lines.len());
    for line in lines {
        parse_entry(line)?;
        let d = pae_sha256(QORCAP_ENTRY_PAYLOAD_TYPE, line);
        sv.add_hop_digest(&d)?;
        digests.push(d);
    }
    Ok(QorcapSessionSeal {
        leaf_digests: digests,
        root: sv.merkle_root(),
        hop_count: sv.hop_count(),
    })
}

fn hex32(b: &[u8; 32]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Canonical `qor.session.v2` seal payload (key-sorted, whitespace-free)
/// for `SessionVerifierV2::verify_seal_record`. `prev_seal_root` is
/// `Some` on every seal after the first.
pub fn closing_seal_payload(
    first_hop: u64,
    hop: u64,
    closed: bool,
    root: &[u8; 32],
    prev_seal_root: Option<&[u8; 32]>,
) -> Vec<u8> {
    let prev = match prev_seal_root {
        Some(p) => format!("\"prev_seal_root\":\"{}\",", hex32(p)),
        None => String::new(),
    };
    format!(
        "{{\"closed\":{closed},\"first_hop\":{first_hop},\"hop\":{hop},{prev}\"schema\":\"qor.session.v2\",\"seal_root\":\"{}\"}}",
        hex32(root)
    )
    .into_bytes()
}

/// Largest power of two strictly below `n` (RFC 6962 subtree split).
fn split_k(n: u64) -> u64 {
    debug_assert!(n >= 2);
    let mut k = 1u64;
    while k < n {
        k <<= 1;
    }
    k >> 1
}

fn subtree_path(
    digests: &[[u8; 32]],
    index: usize,
    out: &mut Vec<[u8; 32]>,
) -> Result<(), VerifyError> {
    let n = digests.len();
    if n <= 1 {
        return Ok(());
    }
    let k = split_k(n as u64) as usize;
    if index < k {
        subtree_path(&digests[..k], index, out)?;
        out.push(merkle_root(&digests[k..])?);
    } else {
        subtree_path(&digests[k..], index - k, out)?;
        out.push(merkle_root(&digests[..k])?);
    }
    Ok(())
}

/// RFC 6962 §2.1.1 audit path for `index` over the full leaf digest
/// list (bottom-up sibling subtree roots). Returns `None` when `index`
/// is out of range.
pub fn inclusion_path(digests: &[[u8; 32]], index: u64) -> Option<Vec<[u8; 32]>> {
    if digests.is_empty() || index >= digests.len() as u64 {
        return None;
    }
    let mut out = Vec::new();
    subtree_path(digests, index as usize, &mut out).ok()?;
    Some(out)
}

/// RFC 6962 §2.1.4.2 audit-path fold: recompute the root from
/// `leaf_pae_sha256` + `path` and require it to equal `expected_root`.
/// The path must land exactly on the declared tree boundary: a fold
/// that stops above the root level (too few siblings for `tree_size`)
/// or that still has siblings left after reaching it (extra path
/// items) is rejected before root equality is considered — only an
/// honest (leaf_index, tree_size, path, root) quadruple is admitted.
/// `Err(SchemaError)` for an empty tree or out-of-range index;
/// `Err(PrevHashMismatch)` when the path does not end exactly at the
/// root level or the recomputed root differs (the leaf, path, tree
/// size, or claimed root is inconsistent).
pub fn check_inclusion(
    leaf_pae_sha256: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> Result<(), VerifyError> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(VerifyError::SchemaError);
    }
    let mut r = merkle_leaf(leaf_pae_sha256);
    let mut f = leaf_index;
    let mut s = tree_size - 1;
    for p in path {
        if s == 0 {
            // The fold already reached the root level; any further
            // sibling is beyond the declared tree's audit path.
            return Err(VerifyError::PrevHashMismatch);
        }
        if (f & 1) == 1 || f == s {
            r = merkle_node(p, &r);
            if (f & 1) == 0 {
                while (f & 1) == 0 && f != 0 {
                    f >>= 1;
                    s >>= 1;
                }
            }
        } else {
            r = merkle_node(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 {
        // The path ended above the root level: too few siblings for
        // the declared tree_size (truncated or mismatched path).
        return Err(VerifyError::PrevHashMismatch);
    }
    if &r == expected_root {
        Ok(())
    } else {
        Err(VerifyError::PrevHashMismatch)
    }
}
