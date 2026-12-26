//! Wave W1 PR-level outbox Merkle root Layer-3 C2SP checkpoint cross-check.
//!
//! Per Post-v2 QorLounge Spec (§3 & §4): `qor-anchor` anchors finalized PR
//! or release `session_v2` Merkle roots only (never per-turn messages).
//! Unanchored chains grade honestly as `CryptographicChainValidUnanchored`;
//! conflicting C2SP checkpoints fail closed with `FailRollbackDetected`.
//! Every checkpoint cross-check requires a non-empty `expected_origin`.

use crate::AnchorError;
use qor_verify_core::anchor_v2::{
    cross_check_outbox_checkpoint, OutboxCheckpointStatus, TrustedWitness,
};
use qor_verify_core::verdict_v2::{grade_outbox_chain, AnchorOutcome, OutboxFault, VerdictCode};

/// Result of cross-checking a finalized PR outbox `session_v2` Merkle root
/// against optional Layer-3 C2SP checkpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxAnchorResult {
    pub session_merkle_root: [u8; 32],
    pub checkpoint_count: usize,
    pub verdict: VerdictCode,
}

/// Cross-checks optional C2SP checkpoints for a finalized PR outbox Merkle root.
///
/// - Zero checkpoints -> `VerdictCode::CryptographicChainValidUnanchored`.
/// - Empty `expected_origin` with presented checkpoints -> fail closed.
/// - Conflicting checkpoints -> `Err(AnchorError::Verify(...))` (caller maps to
///   `VerdictCode::FailRollbackDetected`).
/// - Matching root with cryptographic witness quorum ->
///   `VerdictCode::VerifiedAnchoredPq`.
/// - Matching root without quorum -> `VerdictCode::FailAnchorQuorumUnmet`.
pub fn verify_pr_outbox_checkpoints(
    session_merkle_root: [u8; 32],
    expected_tree_size: u64,
    checkpoint_texts: &[String],
    expected_origin: &str,
    witnesses: &[TrustedWitness],
    quorum: usize,
) -> Result<OutboxAnchorResult, AnchorError> {
    if checkpoint_texts.is_empty() {
        return Ok(OutboxAnchorResult {
            session_merkle_root,
            checkpoint_count: 0,
            verdict: grade_outbox_chain(true, AnchorOutcome::Absent, false, OutboxFault::None),
        });
    }
    if expected_origin.is_empty() {
        return Err(AnchorError::Missing("expected_origin"));
    }
    if expected_tree_size == 0 {
        return Err(AnchorError::Missing("expected_tree_size"));
    }
    let status = cross_check_outbox_checkpoint(
        &session_merkle_root,
        expected_tree_size,
        checkpoint_texts,
        expected_origin,
        witnesses,
        quorum,
    )
    .map_err(AnchorError::Verify)?;
    let verdict = match status {
        OutboxCheckpointStatus::Unanchored => {
            grade_outbox_chain(true, AnchorOutcome::Absent, false, OutboxFault::None)
        }
        other => grade_outbox_chain(true, other.to_anchor_outcome(), false, OutboxFault::None),
    };
    Ok(OutboxAnchorResult {
        session_merkle_root,
        checkpoint_count: checkpoint_texts.len(),
        verdict,
    })
}
