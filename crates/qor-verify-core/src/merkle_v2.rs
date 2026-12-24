//! RFC 6962 domain-separated Merkle hashing over **PAE digests**
//! (QorHub v2 §2.3): leaves are `SHA-256(0x00 || pae_sha256)`, interior
//! nodes are `SHA-256(0x01 || left || right)`.
//!
//! Per RFC 10073's non-SUF-CMA guidance, leaves and dedup keys MUST NEVER
//! hash raw composite signature bytes — `push_leaf` accepts only the
//! 32-byte `pae_sha256` digest.
//!
//! Zero-heap, `no_alloc`-compatible: `MerkleStack` is a 64-entry compact
//! subtree stack supporting up to `u64::MAX` streaming leaves with no
//! `16`-entry / `64 KiB` cap.

use crate::error::VerifyError;
use sha2::{Digest, Sha256};

pub const SEAL_INTERVAL: u64 = 64;
/// Domain byte for leaf hashes (RFC 6962 §2.1).
pub const LEAF_DOMAIN: u8 = 0x00;
/// Domain byte for interior node hashes.
pub const NODE_DOMAIN: u8 = 0x01;

/// `SHA-256(0x00 || pae_sha256)` — leaf over a DSSE PAE digest.
pub fn merkle_leaf(pae_sha256: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([LEAF_DOMAIN]);
    h.update(pae_sha256);
    h.finalize().into()
}

/// `SHA-256(0x01 || left || right)` — interior node.
pub fn merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([NODE_DOMAIN]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// `SHA-256("")` — the empty-tree root per RFC 6962.
pub fn empty_root() -> [u8; 32] {
    Sha256::digest([]).into()
}

/// A hybrid PQ session seal is due every `SEAL_INTERVAL` hops and
/// unconditionally on session close (`SESSION_SEAL`).
pub fn seal_due(hop_count: u64, closing: bool) -> bool {
    closing || (hop_count > 0 && hop_count.is_multiple_of(SEAL_INTERVAL))
}

/// Streaming RFC 6962 Merkle Tree Hash accumulator. Holds at most 64
/// subtree fronts (one per popcount bit of `count`), so arbitrarily long
/// sessions verify with O(log n) state and no legacy caps.
pub struct MerkleStack {
    /// Subtree fronts, strictly decreasing in power-of-two size.
    fronts: [[u8; 32]; 64],
    /// `sizes[i]` = number of leaves folded into `fronts[i]`.
    sizes: [u64; 64],
    len: usize,
    count: u64,
}

impl Default for MerkleStack {
    fn default() -> Self { Self::new() }
}

impl MerkleStack {
    pub fn new() -> Self {
        Self { fronts: [[0u8; 32]; 64], sizes: [0u64; 64], len: 0, count: 0 }
    }

    pub fn leaf_count(&self) -> u64 { self.count }

    /// Fold one `pae_sha256` leaf digest into the tree. Returns
    /// `Err(VerifyError::BufferTooSmall)` only on `u64` overflow of the
    /// leaf count (unreachable in practice).
    pub fn push_leaf(&mut self, pae_sha256: &[u8; 32]) -> Result<(), VerifyError> {
        self.count = self.count.checked_add(1).ok_or(VerifyError::BufferTooSmall)?;
        let mut size = 1u64;
        let mut h = merkle_leaf(pae_sha256);
        while self.len > 0 && self.sizes[self.len - 1] == size {
            self.len -= 1;
            h = merkle_node(&self.fronts[self.len], &h);
            size *= 2;
        }
        self.fronts[self.len] = h;
        self.sizes[self.len] = size;
        self.len += 1;
        Ok(())
    }

    /// RFC 6962 root of the accumulated tree: right-associative fold of
    /// the descending subtree fronts, which equals the largest-power-of-2
    /// split `MTH(0..n)`.
    pub fn root(&self) -> [u8; 32] {
        if self.len == 0 { return empty_root(); }
        let mut acc = self.fronts[self.len - 1];
        for i in (0..self.len - 1).rev() {
            acc = merkle_node(&self.fronts[i], &acc);
        }
        acc
    }
}

/// Convenience root over an in-memory digest slice (test/vector use).
pub fn merkle_root(digests: &[[u8; 32]]) -> Result<[u8; 32], VerifyError> {
    let mut st = MerkleStack::new();
    for d in digests {
        st.push_leaf(d)?;
    }
    Ok(st.root())
}
