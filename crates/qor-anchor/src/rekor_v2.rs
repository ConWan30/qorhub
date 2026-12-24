//! Rekor v2 `hashedrekord` client (§4.1): the DSSE PAE hash and
//! signature are extracted into the log's entry submission; the
//! returned tiled RFC 6962 inclusion proof plus M-of-N
//! witness-cosigned C2SP checkpoint is verified entirely offline —
//! the checkpoint goes through `anchor_v2::evaluate_anchor_policy`
//! (the cryptographic quorum path) and the computed Merkle root must
//! equal the checkpoint's committed root. Zero network lookups during
//! verification; the transport is only used for submission.

use crate::{AnchorError, AnchorTransport, TransportRequest};
use qor_verify_core::anchor_v2::{
    evaluate_anchor_policy, AnchorDoc, AnchorPolicy, AnchorSummary,
};
use qor_verify_core::{b64_decode_strict, jcs::Value};
use sha2::{Digest, Sha256};

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

fn decode_hex(s: &str, n: usize) -> Option<Vec<u8>> {
    if s.len() != n * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..n)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()
}

/// Build a Rekor v2 `hashedrekord` submission body: the DSSE PAE
/// SHA-256 (what the log commits to) plus the signature and the
/// signer's SPKI DER (Ed25519 or ML-DSA-44, base64).
pub fn hashedrekord_submission(
    pae_sha256: &[u8; 32],
    signature_b64: &str,
    spki_der_b64: &str,
) -> serde_json::Value {
    serde_json::json!({
        "kind": "hashedrekord",
        "apiVersion": "0.0.2",
        "spec": {
            "data": {
                "hash": {
                    "algorithm": "sha256",
                    "value": hex(pae_sha256)
                }
            },
            "signature": {
                "content": signature_b64,
                "publicKey": { "content": spki_der_b64 }
            }
        }
    })
}

/// A returned Rekor v2 inclusion proof: RFC 6962 audit path plus the
/// witness-cosigned C2SP checkpoint text.
#[derive(Clone, Debug)]
pub struct RekorProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    /// Hex-parsed RFC 6962 audit path, bottom-up.
    pub inclusion_path: Vec<[u8; 32]>,
    /// Full C2SP `tlog-checkpoint` note text (LF 3-line body +
    /// `— name b64` cosignature lines).
    pub checkpoint_text: String,
    /// Base64 entry `body` bytes the leaf commits to.
    pub leaf_body: Vec<u8>,
}

/// RFC 6962 §2.1.4.2 audit-path fold: `HASH(0x00 || leaf)` bottom-up
/// with `HASH(0x01 || ...)` inner nodes. Returns the computed root.
pub fn rfc6962_root(
    leaf_data: &[u8],
    leaf_index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
) -> Result<[u8; 32], AnchorError> {
    if tree_size == 0 || leaf_index >= tree_size {
        return Err(AnchorError::Malformed);
    }
    let mut r = sha256(&[&[0x00u8], leaf_data].concat());
    let mut f = leaf_index;
    let mut s = tree_size - 1;
    for p in path {
        if (f & 1) == 1 || f == s {
            r = sha256(&[&[0x01u8], &p[..], &r[..]].concat());
            if (f & 1) == 0 {
                while (f & 1) == 0 && f != 0 {
                    f >>= 1;
                    s >>= 1;
                }
            }
        } else {
            r = sha256(&[&[0x01u8], &r[..], &p[..]].concat());
        }
        f >>= 1;
        s >>= 1;
    }
    Ok(r)
}

/// Parse the log's entry response: `{ "<uuid>": { "body": "<b64>",
/// "verification": { "inclusionProof": { checkpoint, hashes, logIndex,
/// rootHash, treeSize } } } }` — also tolerates the proof at top level.
pub fn parse_entry_response(body: &[u8]) -> Result<RekorProof, AnchorError> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| AnchorError::Malformed)?;
    let entry = match v.as_object() {
        Some(m) if m.len() == 1 && m.values().next().is_some_and(|e| e.is_object()) => {
            m.values().next().unwrap().clone()
        }
        _ => v.clone(),
    };
    let proof = entry
        .get("verification")
        .and_then(|v| v.get("inclusionProof"))
        .or_else(|| entry.get("inclusionProof"))
        .ok_or(AnchorError::Missing("inclusionProof"))?;
    let leaf_body = b64_decode_strict(
        entry
            .get("body")
            .and_then(|b| b.as_str())
            .ok_or(AnchorError::Missing("body"))?,
    )
    .map_err(|_| AnchorError::Malformed)?;
    let to_u64 = |k: &str| -> Result<u64, AnchorError> {
        match proof.get(k) {
            Some(serde_json::Value::Number(n)) => n.as_u64().ok_or(AnchorError::Malformed),
            Some(serde_json::Value::String(s)) => {
                s.parse::<u64>().map_err(|_| AnchorError::Malformed)
            }
            _ => Err(AnchorError::Malformed),
        }
    };
    let leaf_index = to_u64("logIndex")?;
    let tree_size = to_u64("treeSize")?;
    let hashes = proof
        .get("hashes")
        .and_then(|h| h.as_array())
        .ok_or(AnchorError::Missing("hashes"))?;
    let mut inclusion_path = Vec::with_capacity(hashes.len());
    for h in hashes {
        let s = h.as_str().ok_or(AnchorError::Malformed)?;
        let b = decode_hex(s, 32).ok_or(AnchorError::Malformed)?;
        inclusion_path.push(b.try_into().map_err(|_| AnchorError::Malformed)?);
    }
    let checkpoint_text = match proof.get("checkpoint") {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Object(o)) => o
            .get("note")
            .or_else(|| o.get("checkpoint"))
            .and_then(|n| n.as_str())
            .ok_or(AnchorError::Malformed)?
            .to_string(),
        _ => return Err(AnchorError::Missing("checkpoint")),
    };
    Ok(RekorProof { leaf_index, tree_size, inclusion_path, checkpoint_text, leaf_body })
}

/// Submit a `hashedrekord` entry: `POST {base}/api/v2/entries`,
/// `application/json`, expecting `201 Created` (Rekor) or `200`.
pub fn submit_entry(
    transport: &mut impl AnchorTransport,
    base_url: &str,
    submission: &serde_json::Value,
) -> Result<RekorProof, AnchorError> {
    let url = format!("{}/api/v2/entries", base_url.trim_end_matches('/'));
    let body = serde_json::to_vec(submission).map_err(|_| AnchorError::Malformed)?;
    let req = TransportRequest::post(&url, "application/json", &body);
    let resp = transport.request(&req)?;
    if !matches!(resp.status, 200 | 201) {
        return Err(AnchorError::Http(resp.status));
    }
    parse_entry_response(&resp.body)
}

/// Full offline verification of a returned Rekor v2 proof against the
/// pinned `AnchorPolicy`:
///
/// 1. Recompute the RFC 6962 root from the leaf body + audit path and
///    require it to equal the checkpoint's committed root hash.
/// 2. Evaluate the witness-cosigned checkpoint through the
///    cryptographic quorum path (`evaluate_anchor_policy` — every
///    counted cosignature is `pq::verify`ed). The policy must pin the
///    log's own signing key as a `0x04`/`0x06` witness when the
///    checkpoint carries a log signature line.
///
/// Returns the kernel `AnchorSummary` — the caller may then elevate
/// `VERIFIED_ANCHORED_PQ` via `grade_chain_with_anchor`.
pub fn verify_rekor_anchor(
    proof: &RekorProof,
    session_root_sha256: [u8; 32],
    anchored_epoch: u64,
    policy: &AnchorPolicy,
) -> Result<AnchorSummary, AnchorError> {
    let computed = rfc6962_root(
        &proof.leaf_body,
        proof.leaf_index,
        proof.tree_size,
        &proof.inclusion_path,
    )?;
    let cp = qor_verify_core::anchor_v2::parse_checkpoint(&proof.checkpoint_text)
        .map_err(AnchorError::Verify)?;
    if cp.root_hash != computed {
        return Err(AnchorError::Malformed); // proof does not bind the checkpoint root
    }
    let anchor = AnchorDoc {
        session_root_sha256,
        anchored_epoch,
        checkpoint_texts: Some(vec![proof.checkpoint_text.clone()]),
        hash_envelope: None,
        scitt_receipt: None,
        rfc3161: None,
        ots: None,
        rail_b: None,
    };
    Ok(evaluate_anchor_policy(&anchor, policy)?)
}

/// Convenience: JSON doc builder for the anchor sidecar member
/// (`rail_a.checkpoints`) — for embedders that persist anchor evidence
/// in `qor.anchor.v2` form for later offline re-verification.
pub fn anchor_rail_a_value(proof: &RekorProof) -> Value {
    Value::Object(vec![(
        "checkpoints".to_string(),
        Value::Array(vec![Value::String(proof.checkpoint_text.clone())]),
    )])
}
