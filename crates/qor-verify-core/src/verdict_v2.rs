//! `qor.verdict.v2` — graded epistemic machine verdicts (QorHub v2 §2.4).
//!
//! Deterministic, non-inflatable codes: weaker evidence can never borrow
//! stronger assurance labels. A valid-but-unanchored chain is
//! `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED` — never `VERIFIED_ANCHORED_PQ`;
//! `VERIFIED_*` claims without an adjacent `evidence` field degrade to
//! `ABSTAIN_UNCERTAIN`. Every verdict record requires a non-empty
//! `honest_limits` notice, and `FAIL_*` verdicts require `detail`.
//!
//! Zero-heap, `no_alloc`-compatible.

use crate::error::VerifyError;
use crate::jcs_v2::{canonicalize_v2_into, find_field_v2, FieldStatus};

pub const VERDICT_SCHEMA: &str = "qor.verdict.v2";
/// Maximum canonical verdict record accepted.
pub const MAX_VERDICT_RECORD: usize = 4096;

/// The normative `qor.verdict.v2` code registry (§2.4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerdictCode {
    VerifiedAnchoredPq,
    VerifiedLocalHardwareOnly,
    CryptographicChainValidUnanchored,
    TaintedAutonomousAction,
    MandateViolationAborted,
    Partial,
    AbstainUncertain,
    FailSigInvalid,
    FailNonCanonicalJcs,
    FailTorsionKey,
    FailDowngradeForbidden,
    FailRollbackDetected,
    FailKelDuplicity,
    FailMcpToolRugpull,
    FailSodViolation,
    FailAnchorQuorumUnmet,
}

impl VerdictCode {
    pub const ALL: [VerdictCode; 16] = [
        Self::VerifiedAnchoredPq,
        Self::VerifiedLocalHardwareOnly,
        Self::CryptographicChainValidUnanchored,
        Self::TaintedAutonomousAction,
        Self::MandateViolationAborted,
        Self::Partial,
        Self::AbstainUncertain,
        Self::FailSigInvalid,
        Self::FailNonCanonicalJcs,
        Self::FailTorsionKey,
        Self::FailDowngradeForbidden,
        Self::FailRollbackDetected,
        Self::FailKelDuplicity,
        Self::FailMcpToolRugpull,
        Self::FailSodViolation,
        Self::FailAnchorQuorumUnmet,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::VerifiedAnchoredPq => "VERIFIED_ANCHORED_PQ",
            Self::VerifiedLocalHardwareOnly => "VERIFIED_LOCAL_HARDWARE_ONLY",
            Self::CryptographicChainValidUnanchored => "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED",
            Self::TaintedAutonomousAction => "TAINTED_AUTONOMOUS_ACTION",
            Self::MandateViolationAborted => "MANDATE_VIOLATION_ABORTED",
            Self::Partial => "PARTIAL",
            Self::AbstainUncertain => "ABSTAIN_UNCERTAIN",
            Self::FailSigInvalid => "FAIL_SIG_INVALID",
            Self::FailNonCanonicalJcs => "FAIL_NON_CANONICAL_JCS",
            Self::FailTorsionKey => "FAIL_TORSION_KEY",
            Self::FailDowngradeForbidden => "FAIL_DOWNGRADE_FORBIDDEN",
            Self::FailRollbackDetected => "FAIL_ROLLBACK_DETECTED",
            Self::FailKelDuplicity => "FAIL_KEL_DUPLICITY",
            Self::FailMcpToolRugpull => "FAIL_MCP_TOOL_RUGPULL",
            Self::FailSodViolation => "FAIL_SOD_VIOLATION",
            Self::FailAnchorQuorumUnmet => "FAIL_ANCHOR_QUORUM_UNMET",
        }
    }

    pub const fn from_name(s: &str) -> Option<Self> {
        let mut i = 0;
        while i < Self::ALL.len() {
            if const_eq(Self::ALL[i].name(), s) {
                return Some(Self::ALL[i]);
            }
            i += 1;
        }
        None
    }

    pub const fn is_fail(self) -> bool {
        let b = self.name().as_bytes();
        b.len() > 4 && b[0] == b'F' && b[1] == b'A' && b[2] == b'I' && b[3] == b'L'
    }

    /// Claims that require adjacent evidence to be emitted.
    pub const fn requires_evidence(self) -> bool {
        matches!(self, Self::VerifiedAnchoredPq | Self::VerifiedLocalHardwareOnly)
    }
}

const fn const_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() { return false; }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] { return false; }
        i += 1;
    }
    true
}

/// Structural validation of one `qor.verdict.v2` record (canonical JSON
/// via `canon` scratch `>= json.len()`): `schema`, registered `verdict`
/// code, non-empty `honest_limits`, and `detail` beside every `FAIL_*`.
/// Returns the parsed code on success.
pub fn validate_verdict_record(
    json: &[u8],
    canon: &mut [u8],
) -> Result<VerdictCode, VerifyError> {
    if json.len() > MAX_VERDICT_RECORD { return Err(VerifyError::SchemaError); }
    let n = canonicalize_v2_into(json, canon)?;
    let canon = &canon[..n];
    match find_field_v2(canon, "schema")? {
        FieldStatus::Present(v) if v == b"\"qor.verdict.v2\"" => {}
        _ => return Err(VerifyError::SchemaError),
    }
    let code = match find_field_v2(canon, "verdict")? {
        FieldStatus::Present(v) => {
            if v.len() < 2 || v[0] != b'"' { return Err(VerifyError::SchemaError); }
            let body = &v[1..v.len() - 1];
            let s = core::str::from_utf8(body).map_err(|_| VerifyError::SchemaError)?;
            VerdictCode::from_name(s).ok_or(VerifyError::SchemaError)?
        }
        _ => return Err(VerifyError::SchemaError),
    };
    match find_field_v2(canon, "honest_limits")? {
        FieldStatus::Present(v) if v.len() > 2 && v[0] == b'"' => {}
        _ => return Err(VerifyError::SchemaError),
    }
    if code.is_fail() {
        match find_field_v2(canon, "detail")? {
            FieldStatus::Present(v) if v.len() > 2 && v[0] == b'"' => {}
            _ => return Err(VerifyError::SchemaError),
        }
    }
    Ok(code)
}

/// Whether any recognized evidence field is present and non-empty.
fn has_evidence(canon: &[u8]) -> Result<bool, VerifyError> {
    for f in ["evidence", "anchor_evidence", "anchor_proof", "anchors", "hw_evidence"] {
        if let FieldStatus::Present(v) = find_field_v2(canon, f)? {
            let empty = v.len() == 2
                && ((v[0] == b'{' && v[1] == b'}')
                    || (v[0] == b'[' && v[1] == b']')
                    || (v[0] == b'"' && v[1] == b'"'));
            if !empty {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Derive the kernel verdict for a verdict record (non-inflation):
/// structurally invalid input is `FAIL_NON_CANONICAL_JCS`; `VERIFIED_*`
/// claims without evidence degrade to `ABSTAIN_UNCERTAIN`; otherwise the
/// declared code passes through (weaker labels are emitted as-is).
pub fn derive_verdict(json: &[u8], canon: &mut [u8]) -> VerdictCode {
    let n = match canonicalize_v2_into(json, canon) {
        Ok(n) => n,
        Err(_) => return VerdictCode::FailNonCanonicalJcs,
    };
    let code = match validate_verdict_record(json, canon) {
        Ok(c) => c,
        Err(_) => return VerdictCode::FailNonCanonicalJcs,
    };
    if code.requires_evidence() {
        match has_evidence(&canon[..n]) {
            Ok(true) => {}
            _ => return VerdictCode::AbstainUncertain,
        }
    }
    code
}

/// Graded assembly: the verdict a chain deserves given what was actually
/// checked. `chain_ok` = all signatures + canonical hashes + Merkle
/// links verified; `anchored` = a caller-pinned Layer-3 anchor quorum
/// passed; `hw_witnessed` = local hardware attestation passed.
/// Zero inflation: unanchored is `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED`.
pub fn grade_chain(chain_ok: bool, anchored: bool, hw_witnessed: bool) -> VerdictCode {
    if !chain_ok { return VerdictCode::FailSigInvalid; }
    if anchored { return VerdictCode::VerifiedAnchoredPq; }
    if hw_witnessed { return VerdictCode::VerifiedLocalHardwareOnly; }
    VerdictCode::CryptographicChainValidUnanchored
}

/// Recorded outcome of an actual Layer-3 anchor evaluation (T-0273,
/// §2.4/§4): `anchor_v2::anchor_outcome` is the only producer —
/// `Verified` exists solely because an `AnchorReceipt` checked out
/// against the pinned `AnchorPolicy`, never a caller assertion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnchorOutcome {
    /// No anchor evidence presented at all.
    Absent,
    /// Evidence was presented but failed to verify (forge, split-view,
    /// wrong quorum, untrusted witness, malformed receipt).
    Failed,
    /// An `AnchorReceipt` verified against the pinned `AnchorPolicy`.
    Verified,
}

/// Evidence-gated grading (T-0273): `VERIFIED_ANCHORED_PQ` is emitted
/// ONLY for `AnchorOutcome::Verified`; presented-but-failed anchor
/// evidence surfaces honestly as `FAIL_ANCHOR_QUORUM_UNMET`, and
/// absent evidence degrades to `VERIFIED_LOCAL_HARDWARE_ONLY` or
/// `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED` — anchor claims can never
/// inflate past the evidence actually verified.
pub const fn grade_chain_anchored(
    chain_ok: bool,
    anchor: AnchorOutcome,
    hw_witnessed: bool,
) -> VerdictCode {
    if !chain_ok { return VerdictCode::FailSigInvalid; }
    match anchor {
        AnchorOutcome::Verified => VerdictCode::VerifiedAnchoredPq,
        AnchorOutcome::Failed => VerdictCode::FailAnchorQuorumUnmet,
        AnchorOutcome::Absent => {
            if hw_witnessed {
                VerdictCode::VerifiedLocalHardwareOnly
            } else {
                VerdictCode::CryptographicChainValidUnanchored
            }
        }
    }
}

/// Deterministic fault classes detected during Wave W1 outbox ingest and
/// split-view / Witness-TOCTOU checks (zero renumbering of the 16
/// normative `VerdictCode::ALL` entries).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboxFault {
    /// No outbox fault observed.
    None,
    /// Monotonic `(host_epoch, epoch_hop_seq)` rollback or Witness-TOCTOU.
    EpochHopRollback,
    /// Two conflicting envelopes at the same `(seat, host_epoch, epoch_hop_seq)`
    /// or a checkpoint root mismatch for the same `(origin, tree_size)`.
    SplitViewEquivocation,
    /// Two conflicting envelopes or KEL events at the same `(scid/seat, kel_seq)`.
    KelDuplicity,
    /// Signature check failed on an outbox envelope.
    SignatureInvalid,
    /// Non-canonical Qor-JCS-v2, non-ASCII key, or invalid counter string.
    NonCanonicalJcs,
}

/// Map a Wave W1 `OutboxFault` to its exact normative `VerdictCode`.
pub const fn map_outbox_fault(fault: OutboxFault) -> Option<VerdictCode> {
    match fault {
        OutboxFault::None => None,
        OutboxFault::EpochHopRollback | OutboxFault::SplitViewEquivocation => {
            Some(VerdictCode::FailRollbackDetected)
        }
        OutboxFault::KelDuplicity => Some(VerdictCode::FailKelDuplicity),
        OutboxFault::SignatureInvalid => Some(VerdictCode::FailSigInvalid),
        OutboxFault::NonCanonicalJcs => Some(VerdictCode::FailNonCanonicalJcs),
    }
}

/// Evidence-gated grading for an outbox-backed PR chain: any detected
/// `OutboxFault` fails closed to its exact `VerdictCode`
/// (`FailRollbackDetected` / `FailKelDuplicity` / etc.); otherwise
/// delegates to `grade_chain_anchored` so unanchored chains grade as
/// `CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED`.
pub const fn grade_outbox_chain(
    chain_ok: bool,
    anchor: AnchorOutcome,
    hw_witnessed: bool,
    fault: OutboxFault,
) -> VerdictCode {
    if let Some(code) = map_outbox_fault(fault) {
        return code;
    }
    grade_chain_anchored(chain_ok, anchor, hw_witnessed)
}
