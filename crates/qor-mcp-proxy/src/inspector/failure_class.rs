//! Closed-enum cross-tenant privacy wall (Phase 2A, Appendix C Rail 4).
//!
//! Telemetry leaving a tenant boundary is restricted strictly to the
//! compile-time closed `FailureClassId` enum — zero free-text parameters,
//! zero counts, sizes, hashes, file paths, prompts, or timestamps.
//! Opt-in is OFF by default and tenant identifiers are stripped before queuing.

use qor_verify_core::{Value, VerdictCode};

/// Compile-time closed failure-class taxonomy for anonymized telemetry.
///
/// Every variant is a pure unit variant with zero attached data.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum FailureClassId {
    None,
    CanonicalJcsError,
    BundleSchemaInvalid,
    SignatureInvalid,
    TorsionKeyRejected,
    DowngradeForbidden,
    RollbackOrSplitView,
    KelDuplicity,
    McpToolRugpull,
    SodPolicyViolation,
    AnchorQuorumUnmet,
    TaintBindingViolation,
    MandateViolation,
    SessionMissingOrUncertain,
    PartialEvidence,
}

impl FailureClassId {
    /// Complete compile-time closed registry of all failure classes.
    pub const ALL: [FailureClassId; 15] = [
        Self::None,
        Self::CanonicalJcsError,
        Self::BundleSchemaInvalid,
        Self::SignatureInvalid,
        Self::TorsionKeyRejected,
        Self::DowngradeForbidden,
        Self::RollbackOrSplitView,
        Self::KelDuplicity,
        Self::McpToolRugpull,
        Self::SodPolicyViolation,
        Self::AnchorQuorumUnmet,
        Self::TaintBindingViolation,
        Self::MandateViolation,
        Self::SessionMissingOrUncertain,
        Self::PartialEvidence,
    ];

    /// Stable machine identifier for this failure class.
    pub const fn id(self) -> &'static str {
        match self {
            Self::None => "FC_NONE",
            Self::CanonicalJcsError => "FC_CANONICAL_JCS_ERROR",
            Self::BundleSchemaInvalid => "FC_BUNDLE_SCHEMA_INVALID",
            Self::SignatureInvalid => "FC_SIGNATURE_INVALID",
            Self::TorsionKeyRejected => "FC_TORSION_KEY_REJECTED",
            Self::DowngradeForbidden => "FC_DOWNGRADE_FORBIDDEN",
            Self::RollbackOrSplitView => "FC_ROLLBACK_OR_SPLIT_VIEW",
            Self::KelDuplicity => "FC_KEL_DUPLICITY",
            Self::McpToolRugpull => "FC_MCP_TOOL_RUGPULL",
            Self::SodPolicyViolation => "FC_SOD_POLICY_VIOLATION",
            Self::AnchorQuorumUnmet => "FC_ANCHOR_QUORUM_UNMET",
            Self::TaintBindingViolation => "FC_TAINT_BINDING_VIOLATION",
            Self::MandateViolation => "FC_MANDATE_VIOLATION",
            Self::SessionMissingOrUncertain => "FC_SESSION_MISSING_OR_UNCERTAIN",
            Self::PartialEvidence => "FC_PARTIAL_EVIDENCE",
        }
    }

    /// Parse a closed failure-class identifier.
    pub fn from_id(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.id() == s)
    }

    /// Short deterministic description of the failure class.
    pub const fn description(self) -> &'static str {
        match self {
            Self::None => "No failure class recorded; deterministic chain checks passed.",
            Self::CanonicalJcsError => "Non-canonical JSON, BOM/CR framing, or parse cap violation.",
            Self::BundleSchemaInvalid => "Bundle schema version or structural layout mismatch.",
            Self::SignatureInvalid => "Cryptographic signature or key-id check failed.",
            Self::TorsionKeyRejected => "Low-order or torsion public key rejected.",
            Self::DowngradeForbidden => "Forbidden cryptographic algorithm downgrade detected.",
            Self::RollbackOrSplitView => "Sequence rollback or split-view outbox conflict detected.",
            Self::KelDuplicity => "Key Event Log duplicity or conflicting key event detected.",
            Self::McpToolRugpull => "MCP tool definition digest diverged from pinned digest.",
            Self::SodPolicyViolation => "Separation-of-Duties policy, dual pin, or role check failed.",
            Self::AnchorQuorumUnmet => "External anchor witness quorum requirement unmet.",
            Self::TaintBindingViolation => "Dual-plane taint binding or declassification check failed.",
            Self::MandateViolation => "Mandate attenuation or policy cap constraint failed.",
            Self::SessionMissingOrUncertain => "Required session evidence missing or uncertain.",
            Self::PartialEvidence => "Partial evidence only; full chain requirements incomplete.",
        }
    }

    /// Deterministically map a `VerdictCode` and emitted `check_id` list into
    /// the closed `FailureClassId` taxonomy.
    pub fn classify(verdict: VerdictCode, check_ids: &[String]) -> Self {
        match verdict {
            VerdictCode::VerifiedAnchoredPq
            | VerdictCode::VerifiedLocalHardwareOnly
            | VerdictCode::CryptographicChainValidUnanchored => Self::None,
            VerdictCode::FailNonCanonicalJcs => {
                if check_ids.iter().any(|id| id == "BUNDLE_SCHEMA_INVALID") {
                    Self::BundleSchemaInvalid
                } else {
                    Self::CanonicalJcsError
                }
            }
            VerdictCode::FailSigInvalid => Self::SignatureInvalid,
            VerdictCode::FailTorsionKey => Self::TorsionKeyRejected,
            VerdictCode::FailDowngradeForbidden => Self::DowngradeForbidden,
            VerdictCode::FailRollbackDetected => Self::RollbackOrSplitView,
            VerdictCode::FailKelDuplicity => Self::KelDuplicity,
            VerdictCode::FailMcpToolRugpull => Self::McpToolRugpull,
            VerdictCode::FailSodViolation => Self::SodPolicyViolation,
            VerdictCode::FailAnchorQuorumUnmet => Self::AnchorQuorumUnmet,
            VerdictCode::TaintedAutonomousAction => Self::TaintBindingViolation,
            VerdictCode::MandateViolationAborted => Self::MandateViolation,
            VerdictCode::AbstainUncertain => Self::SessionMissingOrUncertain,
            VerdictCode::Partial => Self::PartialEvidence,
        }
    }
}

/// Strictly closed telemetry record emitted when opt-in is enabled.
///
/// Contains ONLY the closed `failure_class` enum — zero tenant IDs,
/// zero free-text fields, zero counts, sizes, hashes, paths, prompts,
/// or timestamps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TelemetryRecord {
    pub failure_class: FailureClassId,
}

impl TelemetryRecord {
    /// Serialize into canonical JSON `Value` with strictly one key.
    pub fn to_value(self) -> Value {
        Value::Object(vec![(
            String::from("failure_class"),
            Value::String(String::from(self.failure_class.id())),
        )])
    }
}

/// Cross-tenant telemetry sink with default-OFF privacy wall.
#[derive(Clone, Debug, Default)]
pub struct TelemetrySink {
    opt_in: bool,
    queued: Vec<TelemetryRecord>,
}

impl TelemetrySink {
    /// Create a telemetry sink with explicit opt-in flag (`false` by default).
    pub fn new(opt_in: bool) -> Self {
        Self {
            opt_in,
            queued: Vec::new(),
        }
    }

    /// Whether explicit telemetry opt-in is enabled.
    pub fn is_opt_in(&self) -> bool {
        self.opt_in
    }

    /// Record a closed-enum failure class if and only if `opt_in` is true
    /// and `failure_class != FailureClassId::None`.
    ///
    /// Any supplied `tenant_id` is unconditionally stripped and never stored.
    pub fn record(&mut self, tenant_id: Option<&str>, failure_class: FailureClassId) -> bool {
        let _stripped_tenant_id = tenant_id;
        if !self.opt_in || failure_class == FailureClassId::None {
            return false;
        }
        self.queued.push(TelemetryRecord { failure_class });
        true
    }

    /// Read queued anonymized records.
    pub fn records(&self) -> &[TelemetryRecord] {
        &self.queued
    }

    /// Drain queued anonymized records.
    pub fn drain_records(&mut self) -> Vec<TelemetryRecord> {
        std::mem::take(&mut self.queued)
    }
}
