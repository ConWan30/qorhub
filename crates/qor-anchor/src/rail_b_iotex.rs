//! Rail B — IIP-66 offline SLH-DSA epoch-finality light verifier.
//!
//! Verifies IoTeX Roll-DPoS epoch-finality proofs against a pinned
//! delegate set entirely offline: every counted delegate signature is
//! cryptographically verified through `qor_verify_core::pq::verify`
//! (SLH-DSA-SHA2-128s/192s/256s or ML-DSA-65) over a domain-separated
//! canonical checkpoint message. A duplicate delegate, an untrusted
//! `key_id`, a scheme mismatch, a wrong chain id, a root mismatch, or
//! a single forged signature byte fails the proof closed — it can
//! never satisfy quorum or elevate a verdict.
//!
//! [`IotexRailBReceipt`] satisfies `AnchorQuorum::RailB` on its own;
//! [`QorAnchorBundle`] composes a Rail A `AnchorDoc` (evaluated through
//! the kernel's cryptographic `evaluate_anchor_policy`) with a Rail B
//! receipt so `AnchorQuorum::RailABoth` requires BOTH rails to verify.

use qor_verify_core::anchor_v2::{
    evaluate_anchor_policy, AnchorDoc, AnchorPolicy, AnchorQuorum, AnchorReceipt, AnchorSummary,
    RAIL_B_CHAINS,
};
use qor_verify_core::pq;
use qor_verify_core::{AlgorithmId, VerifyError};

/// Domain-separated context for IIP-66 epoch-finality signatures.
pub const IIP66_FINALITY_CTX: &[u8] = b"qorhub.iip66.finality.v1";

/// A pinned Roll-DPoS delegate verification key.
#[derive(Clone, Debug)]
pub struct DelegateKey {
    /// `pq::key_thumbprint(alg, public_key)` — recomputed and matched
    /// at verify time, so a mismatched entry can never verify.
    pub key_id: [u8; 32],
    pub alg: AlgorithmId,
    pub public_key: Vec<u8>,
}

/// Operator-pinned Rail B verifier parameters (never carried inside a
/// proof — delegates and quorum are the trust root).
#[derive(Clone, Debug)]
pub struct RailBPolicy {
    /// Allowed IoTeX chain ids; evaluated ∩ `RAIL_B_CHAINS` ∩ the
    /// kernel `AnchorPolicy::rail_b_chain_ids`.
    pub chain_ids: Vec<u64>,
    /// Pinned Roll-DPoS delegate set for the epoch range.
    pub delegates: Vec<DelegateKey>,
    /// Minimum distinct-delegate signatures required (e.g. 16 of 24).
    pub quorum: usize,
}

/// One delegate signature over the canonical finality message.
#[derive(Clone, Debug)]
pub struct DelegateSig {
    /// Delegate identity — must equal a pinned delegate's `key_id`.
    pub key_id: [u8; 32],
    pub signature: Vec<u8>,
}

/// An IIP-66 epoch-finality proof anchored to a QorHub session root.
#[derive(Clone, Debug)]
pub struct EpochFinalityProof {
    /// IoTeX chain id — must be in {4689, 4690, 4691}.
    pub chain_id: u64,
    /// Roll-DPoS epoch number (> 0).
    pub epoch: u64,
    /// Instant-finality block height (> 0).
    pub block_height: u64,
    /// `qor.session.v2` Merkle root this finality binds to.
    pub session_root_sha256: [u8; 32],
    /// SHA-256 of the epoch's finality checkpoint body.
    pub finality_checkpoint_sha256: [u8; 32],
    /// Anchoring ioID / PQ-MBA address (20-byte EVM form).
    pub mba_address: [u8; 20],
    /// Epoch consensus scheme; every counted delegate must match it.
    pub pq_scheme: AlgorithmId,
    /// Delegate signatures — duplicate delegates are rejected.
    pub signatures: Vec<DelegateSig>,
}

/// Canonical domain-separated finality message the delegates sign.
fn finality_message(p: &EpochFinalityProof) -> Vec<u8> {
    let mut m = Vec::with_capacity(28 + 32 + 32 + 20);
    m.extend_from_slice(b"qorhub.iip66.finality.v1\x00");
    m.extend_from_slice(&p.chain_id.to_be_bytes());
    m.extend_from_slice(&p.epoch.to_be_bytes());
    m.extend_from_slice(&p.block_height.to_be_bytes());
    m.extend_from_slice(&p.session_root_sha256);
    m.extend_from_slice(&p.finality_checkpoint_sha256);
    m.extend_from_slice(&p.mba_address);
    m
}

fn scheme_allowed(alg: AlgorithmId) -> bool {
    matches!(
        alg,
        AlgorithmId::SlhDsaSha2_128s
            | AlgorithmId::SlhDsaSha2_192s
            | AlgorithmId::SlhDsaSha2_256s
            | AlgorithmId::MlDsa65
    )
}

/// Rail B epoch-finality evidence: pinned verifier parameters plus
/// the proof under evaluation. Implements `AnchorReceipt`.
#[derive(Clone, Debug)]
pub struct IotexRailBReceipt {
    pub policy: RailBPolicy,
    pub proof: EpochFinalityProof,
}

impl IotexRailBReceipt {
    /// Cryptographically verify the proof against both the pinned
    /// `RailBPolicy` and the kernel `AnchorPolicy` allowlist. Every
    /// presented delegate signature is verified — any invalid or
    /// forged signature fails the whole proof (no partial credit).
    pub fn verify_rail_b(&self, kernel: &AnchorPolicy) -> Result<(), VerifyError> {
        let (p, pol) = (&self.proof, &self.policy);
        let cid = i64::try_from(p.chain_id).map_err(|_| VerifyError::SchemaError)?;

        if !RAIL_B_CHAINS.contains(&cid)
            || !pol.chain_ids.contains(&p.chain_id)
            || !kernel.rail_b_chain_ids.contains(&cid)
        {
            return Err(VerifyError::SchemaError);
        }
        if p.epoch == 0
            || p.block_height == 0
            || p.session_root_sha256 == [0u8; 32]
            || p.finality_checkpoint_sha256 == [0u8; 32]
        {
            return Err(VerifyError::SchemaError);
        }
        if !scheme_allowed(p.pq_scheme) {
            return Err(VerifyError::SchemaError);
        }
        if pol.quorum == 0
            || pol.quorum > pol.delegates.len()
            || p.signatures.is_empty()
            || p.signatures.len() > pol.delegates.len()
        {
            return Err(VerifyError::SchemaError);
        }

        let msg = finality_message(p);
        let mut seen: Vec<[u8; 32]> = Vec::with_capacity(p.signatures.len());
        let mut verified = 0usize;
        for ds in &p.signatures {
            let Some(d) = pol.delegates.iter().find(|d| d.key_id == ds.key_id) else {
                return Err(VerifyError::SchemaError); // untrusted delegate
            };
            if seen.contains(&ds.key_id) {
                return Err(VerifyError::SchemaError); // duplicate delegate
            }
            seen.push(ds.key_id);
            if d.alg != p.pq_scheme {
                return Err(VerifyError::SchemaError); // epoch scheme mismatch
            }
            if pq::key_thumbprint(d.alg, &d.public_key)? != d.key_id {
                return Err(VerifyError::SchemaError); // pinned key corrupted
            }
            pq::verify(d.alg, &d.public_key, &msg, IIP66_FINALITY_CTX, &ds.signature)?;
            verified += 1;
        }
        if verified < pol.quorum {
            return Err(VerifyError::SchemaError); // quorum unmet
        }
        Ok(())
    }
}

impl AnchorReceipt for IotexRailBReceipt {
    /// A standalone Rail B receipt can only satisfy `RailB` quorum —
    /// under `RailA` or `RailABoth` it is insufficient evidence and
    /// fails closed (compose via [`QorAnchorBundle`] instead).
    fn verify_anchor(&self, policy: &AnchorPolicy) -> Result<AnchorSummary, VerifyError> {
        self.verify_rail_b(policy)?;
        match policy.quorum {
            AnchorQuorum::RailB => Ok(AnchorSummary {
                quorum: policy.quorum,
                rail_a_ok: false,
                rail_b_ok: true,
            }),
            _ => Err(VerifyError::SchemaError),
        }
    }
}

/// Dual-rail anchor evidence: a Rail A `AnchorDoc` (Rekor/SCITT/C2SP)
/// plus a Rail B IIP-66 receipt. Under `AnchorQuorum::RailABoth` BOTH
/// must verify cryptographically; the two rails must also bind to the
/// same session root (cross-rail equivocation rejection).
pub struct QorAnchorBundle<'a> {
    pub rail_a: Option<&'a AnchorDoc>,
    pub rail_b: Option<&'a IotexRailBReceipt>,
}

impl AnchorReceipt for QorAnchorBundle<'_> {
    fn verify_anchor(&self, policy: &AnchorPolicy) -> Result<AnchorSummary, VerifyError> {
        // Cross-rail binding: both rails must anchor the same session root.
        if let (Some(doc), Some(rb)) = (self.rail_a, self.rail_b) {
            if doc.session_root_sha256 != rb.proof.session_root_sha256 {
                return Err(VerifyError::SchemaError);
            }
            if let Some(m) = &doc.rail_b {
                if m.get("chain_id").and_then(|v| v.as_int())
                    != Some(i64::try_from(rb.proof.chain_id).map_err(|_| VerifyError::SchemaError)?)
                {
                    return Err(VerifyError::SchemaError);
                }
            }
        }

        let rail_a_ok = if let Some(doc) = self.rail_a {
            // Evaluate the doc under RailA quorum so a structural `rail_b`
            // member can never carry cryptographic weight for rail B.
            let mut p = policy.clone();
            p.quorum = AnchorQuorum::RailA;
            evaluate_anchor_policy(doc, &p).is_ok()
        } else {
            false
        };
        let rail_b_ok = if let Some(rb) = self.rail_b {
            rb.verify_rail_b(policy).is_ok()
        } else {
            false
        };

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
}
