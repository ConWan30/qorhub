//! Mechanical Verdict-Echo Inspector Engine (Phase 2A, Appendix C Rail 2).
//!
//! `qor-verify-core::verify_bundle_v2` ALWAYS runs first and locks the
//! deterministic header (`authoritative: true`). Optional BYOK commentary is
//! generated strictly from `SanitizedInspectorPrompt` and placed underneath as
//! `authoritative: false`. Any BYOK failure, schema error, unknown `check_id`,
//! override attempt, or banned-word hit drops the commentary block and returns
//! deterministic output only.

use crate::inspector::byok::{
    run_byok_with_abstention, ByokProvider, CommentaryDropReason, DisabledByokProvider,
    NonAuthoritativeCommentary, SanitizedInspectorPrompt,
};
use crate::inspector::failure_class::{FailureClassId, TelemetryRecord, TelemetrySink};
use qor_verify_core::bundle::MAX_BUNDLE_V2_BYTES;
use qor_verify_core::{parse_strict, verify_bundle_v2, BundleV2Summary, Value, VerdictCode, VerifyError};

/// Read-only inspection request for a `qor.bundle.v2` artifact.
#[derive(Clone, Copy, Debug)]
pub struct InspectBundleRequest<'a> {
    pub bundle_json: &'a str,
    pub expected_head_sha: &'a str,
    pub expected_tree_sha256: &'a str,
    pub key_pin: &'a str,
    pub policy_json: &'a str,
    /// Optional caller tenant identifier; stripped immediately before telemetry.
    pub tenant_id: Option<&'a str>,
}

/// Authoritative deterministic header produced strictly by `qor-verify-core`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeterministicHeader {
    authoritative: bool,
    pub schema: String,
    pub verdict: VerdictCode,
    pub honest_limits: String,
    pub bundle_sha256: String,
    pub failing_check_ids: Vec<String>,
    pub verify_errors: Vec<&'static str>,
    pub missing_or_blank_fields: Vec<&'static str>,
    pub failure_class: FailureClassId,
}

impl DeterministicHeader {
    /// Always `true`: deterministic kernel output is the sole source of truth.
    pub const fn authoritative(&self) -> bool {
        self.authoritative
    }

    pub fn to_value(&self) -> Value {
        Value::Object(vec![
            (
                String::from("authoritative"),
                Value::Bool(self.authoritative),
            ),
            (
                String::from("bundle_sha256"),
                Value::String(self.bundle_sha256.clone()),
            ),
            (
                String::from("failing_check_ids"),
                Value::Array(
                    self.failing_check_ids
                        .iter()
                        .map(|s| Value::String(s.clone()))
                        .collect(),
                ),
            ),
            (
                String::from("failure_class"),
                Value::String(String::from(self.failure_class.id())),
            ),
            (
                String::from("honest_limits"),
                Value::String(self.honest_limits.clone()),
            ),
            (
                String::from("missing_or_blank_fields"),
                Value::Array(
                    self.missing_or_blank_fields
                        .iter()
                        .map(|s| Value::String(String::from(*s)))
                        .collect(),
                ),
            ),
            (String::from("schema"), Value::String(self.schema.clone())),
            (
                String::from("verdict"),
                Value::String(String::from(self.verdict.name())),
            ),
            (
                String::from("verify_errors"),
                Value::Array(
                    self.verify_errors
                        .iter()
                        .map(|s| Value::String(String::from(*s)))
                        .collect(),
                ),
            ),
        ])
    }
}

/// Complete Inspector report: locked deterministic header + optional
/// strictly non-authoritative BYOK commentary underneath.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InspectorReport {
    pub deterministic: DeterministicHeader,
    pub commentary: Option<NonAuthoritativeCommentary>,
    pub commentary_dropped_reason: Option<CommentaryDropReason>,
    pub byok_attempts_used: u8,
    pub byok_abstained: bool,
}

impl InspectorReport {
    /// Export-safe deterministic-only view (strips any BYOK commentary so
    /// commentary can never enter a signed or hashed receipt/bundle export).
    pub fn deterministic_only(&self) -> &DeterministicHeader {
        &self.deterministic
    }

    pub fn to_value(&self) -> Value {
        let mut fields = vec![
            (
                String::from("byok_abstained"),
                Value::Bool(self.byok_abstained),
            ),
            (
                String::from("byok_attempts_used"),
                Value::Int(i64::from(self.byok_attempts_used)),
            ),
            (
                String::from("commentary"),
                match &self.commentary {
                    Some(c) => c.to_value(),
                    None => Value::Null,
                },
            ),
            (
                String::from("commentary_dropped_reason"),
                match self.commentary_dropped_reason {
                    Some(r) => Value::String(String::from(r.code())),
                    None => Value::Null,
                },
            ),
            (
                String::from("deterministic"),
                self.deterministic.to_value(),
            ),
        ];
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        Value::Object(fields)
    }
}

/// Deterministic static explanation of a known `qor.bundle.v2` `check_id`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CheckIdExplanation {
    pub check_id: &'static str,
    pub failure_class: FailureClassId,
    pub summary: &'static str,
}

impl CheckIdExplanation {
    pub fn to_value(self) -> Value {
        Value::Object(vec![
            (
                String::from("check_id"),
                Value::String(String::from(self.check_id)),
            ),
            (
                String::from("failure_class"),
                Value::String(String::from(self.failure_class.id())),
            ),
            (
                String::from("summary"),
                Value::String(String::from(self.summary)),
            ),
        ])
    }
}

const KNOWN_CHECK_IDS: &[CheckIdExplanation] = &[
    CheckIdExplanation {
        check_id: "BUNDLE_CAP",
        failure_class: FailureClassId::CanonicalJcsError,
        summary: "Bundle byte length exceeded MAX_BUNDLE_V2_BYTES.",
    },
    CheckIdExplanation {
        check_id: "BOM_FORBIDDEN",
        failure_class: FailureClassId::CanonicalJcsError,
        summary: "UTF-8 byte order mark is forbidden in canonical JSON.",
    },
    CheckIdExplanation {
        check_id: "CR_FORBIDDEN",
        failure_class: FailureClassId::CanonicalJcsError,
        summary: "Carriage return (CR) bytes are forbidden; LF-only required.",
    },
    CheckIdExplanation {
        check_id: "BUNDLE_PARSE",
        failure_class: FailureClassId::CanonicalJcsError,
        summary: "Bundle failed strict JCS JSON parsing.",
    },
    CheckIdExplanation {
        check_id: "BUNDLE_SCHEMA_INVALID",
        failure_class: FailureClassId::BundleSchemaInvalid,
        summary: "Bundle schema field did not match qor.bundle.v2.",
    },
    CheckIdExplanation {
        check_id: "HEAD_SHA_PIN_REQUIRED",
        failure_class: FailureClassId::SodPolicyViolation,
        summary: "Caller must supply a 40-hex expected head_sha pin.",
    },
    CheckIdExplanation {
        check_id: "TREE_SHA256_PIN_REQUIRED",
        failure_class: FailureClassId::SodPolicyViolation,
        summary: "Caller must supply a 64-hex expected tree_sha256 pin.",
    },
    CheckIdExplanation {
        check_id: "POLICY_PIN_REQUIRED",
        failure_class: FailureClassId::SodPolicyViolation,
        summary: "Caller must supply an explicit SoD policy trust root.",
    },
    CheckIdExplanation {
        check_id: "HEAD_SHA_INVALID",
        failure_class: FailureClassId::SodPolicyViolation,
        summary: "Bundle head_sha is missing or not 40 lowercase hex characters.",
    },
    CheckIdExplanation {
        check_id: "TREE_SHA256_INVALID",
        failure_class: FailureClassId::SodPolicyViolation,
        summary: "Bundle tree_sha256 is missing or not 64 lowercase hex characters.",
    },
    CheckIdExplanation {
        check_id: "HEAD_SHA_MISMATCH",
        failure_class: FailureClassId::SodPolicyViolation,
        summary: "Bundle head_sha did not match the caller-pinned head_sha.",
    },
    CheckIdExplanation {
        check_id: "TREE_SHA256_MISMATCH",
        failure_class: FailureClassId::SodPolicyViolation,
        summary: "Bundle tree_sha256 did not match the caller-pinned tree_sha256.",
    },
    CheckIdExplanation {
        check_id: "SOD_POLICY_INVALID",
        failure_class: FailureClassId::SodPolicyViolation,
        summary: "SoD policy document failed schema or strict JSON checks.",
    },
    CheckIdExplanation {
        check_id: "POLICY_ROOT_COLLISION",
        failure_class: FailureClassId::SodPolicyViolation,
        summary: "SoD policy assigns overlapping KEL roots across distinct roles.",
    },
    CheckIdExplanation {
        check_id: "KEL_LOGS_MISSING",
        failure_class: FailureClassId::KelDuplicity,
        summary: "Required kel_logs section is missing from the bundle.",
    },
    CheckIdExplanation {
        check_id: "KEL_ROLE_MISSING",
        failure_class: FailureClassId::SodPolicyViolation,
        summary: "A required SoD role is missing from bundle kel_logs.",
    },
    CheckIdExplanation {
        check_id: "SESSION_MISSING",
        failure_class: FailureClassId::SessionMissingOrUncertain,
        summary: "Bundle session object is missing or malformed.",
    },
    CheckIdExplanation {
        check_id: "SESSION_CHECK_FAILED",
        failure_class: FailureClassId::SignatureInvalid,
        summary: "Session seal chain or key check failed.",
    },
    CheckIdExplanation {
        check_id: "TAINT_BINDING_INVALID",
        failure_class: FailureClassId::TaintBindingViolation,
        summary: "Dual-plane taint_binding structure or witness coverage failed.",
    },
    CheckIdExplanation {
        check_id: "MCP_TOOL_RUGPULL",
        failure_class: FailureClassId::McpToolRugpull,
        summary: "MCP tool definition digest diverged from pinned tool digest.",
    },
    CheckIdExplanation {
        check_id: "OUTBOX_KEL_DUPLICITY",
        failure_class: FailureClassId::KelDuplicity,
        summary: "Conflicting KEL event digest detected for the same seat and kel_seq.",
    },
    CheckIdExplanation {
        check_id: "OUTBOX_SPLIT_VIEW_DETECTED",
        failure_class: FailureClassId::RollbackOrSplitView,
        summary: "Split-view or conflicting outbox envelope detected for the same seat.",
    },
    CheckIdExplanation {
        check_id: "OUTBOX_ENVELOPES_INVALID",
        failure_class: FailureClassId::RollbackOrSplitView,
        summary: "Outbox envelope schema or digest validation failed.",
    },
    CheckIdExplanation {
        check_id: "OUTBOX_SCAN_CAP_EXCEEDED",
        failure_class: FailureClassId::RollbackOrSplitView,
        summary: "Outbox envelope count exceeded deterministic scan cap.",
    },
    CheckIdExplanation {
        check_id: "MANDATE_ATTENUATION_VIOLATION",
        failure_class: FailureClassId::MandateViolation,
        summary: "Child mandate widened caps or globs relative to parent mandate.",
    },
];

/// Look up a deterministic explanation for a `qor.bundle.v2` `check_id`.
pub fn explain_check_id(check_id: &str) -> Option<CheckIdExplanation> {
    KNOWN_CHECK_IDS
        .iter()
        .copied()
        .find(|entry| entry.check_id == check_id)
}

/// Return the full static catalog of known `check_id` explanations.
pub fn known_check_ids() -> &'static [CheckIdExplanation] {
    KNOWN_CHECK_IDS
}

fn is_sanitized_check_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn is_passing_verdict(verdict: VerdictCode) -> bool {
    matches!(
        verdict,
        VerdictCode::VerifiedAnchoredPq
            | VerdictCode::VerifiedLocalHardwareOnly
            | VerdictCode::CryptographicChainValidUnanchored
    )
}

fn collect_missing_or_blank_fields(
    req: &InspectBundleRequest<'_>,
    parsed_bundle: Option<&Result<Value, VerifyError>>,
) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if req.expected_head_sha.trim().is_empty() {
        missing.push("expected_head_sha");
    }
    if req.expected_tree_sha256.trim().is_empty() {
        missing.push("expected_tree_sha256");
    }
    if req.policy_json.trim().is_empty() {
        missing.push("policy_json");
    }
    if req.bundle_json.trim().is_empty() {
        missing.push("bundle_json");
        return missing;
    }
    if let Some(Ok(root)) = parsed_bundle {
        for field in ["schema", "head_sha", "tree_sha256", "kel_logs", "session"] {
            match root.get(field) {
                None | Some(Value::Null) => missing.push(field),
                Some(Value::String(s)) if s.trim().is_empty() => missing.push(field),
                _ => {}
            }
        }
    }
    missing
}

fn map_verify_errors(
    parsed_bundle: Option<&Result<Value, VerifyError>>,
    summary: &BundleV2Summary,
) -> Vec<&'static str> {
    let mut errs = Vec::new();
    if let Some(Err(e)) = parsed_bundle {
        errs.push(e.code());
        return errs;
    }
    if !is_passing_verdict(summary.verdict) {
        let mapped = match summary.detail.as_str() {
            "BOM_FORBIDDEN" => Some(VerifyError::BomForbidden.code()),
            "CR_FORBIDDEN" => Some(VerifyError::CrForbidden.code()),
            "BUNDLE_PARSE" => Some(VerifyError::JsonParseError.code()),
            "BUNDLE_SCHEMA_INVALID" => Some(VerifyError::BundleSchemaInvalid.code()),
            "HEAD_SHA_MISMATCH" => Some(VerifyError::CommitShaMismatch.code()),
            "SESSION_CHECK_FAILED" if summary.verdict == VerdictCode::FailSigInvalid => {
                Some(VerifyError::BadSignature.code())
            }
            _ => match summary.verdict {
                VerdictCode::FailNonCanonicalJcs => Some(VerifyError::NonCanonicalBytes.code()),
                VerdictCode::FailSigInvalid => Some(VerifyError::BadSignature.code()),
                _ => None,
            },
        };
        if let Some(code) = mapped {
            errs.push(code);
        }
    }
    errs
}

fn build_deterministic_header(
    req: &InspectBundleRequest<'_>,
    summary: &BundleV2Summary,
) -> DeterministicHeader {
    let mut failing_check_ids = Vec::new();
    if !is_passing_verdict(summary.verdict) {
        if is_sanitized_check_id(&summary.detail) {
            failing_check_ids.push(summary.detail.clone());
        } else {
            failing_check_ids.push(String::from(summary.verdict.name()));
        }
    }

    // Parse at most once, and skip secondary parse when bundle_json exceeds MAX_BUNDLE_V2_BYTES
    // (verify_bundle_v2 already short-circuited on BUNDLE_CAP).
    let parsed_bundle = if req.bundle_json.len() <= MAX_BUNDLE_V2_BYTES {
        Some(parse_strict(req.bundle_json.as_bytes()))
    } else {
        None
    };

    let verify_errors = map_verify_errors(parsed_bundle.as_ref(), summary);
    let missing_or_blank_fields = collect_missing_or_blank_fields(req, parsed_bundle.as_ref());
    let failure_class = FailureClassId::classify(summary.verdict, &failing_check_ids);

    DeterministicHeader {
        authoritative: true,
        schema: summary.schema.clone(),
        verdict: summary.verdict,
        honest_limits: summary.honest_limits.clone(),
        bundle_sha256: summary.bundle_sha256.clone(),
        failing_check_ids,
        verify_errors,
        missing_or_blank_fields,
        failure_class,
    }
}

/// Read-only QorHub Inspector orchestrating all 4 mechanical Appendix C rails.
#[derive(Debug)]
pub struct QorHubInspector<P: ByokProvider = DisabledByokProvider> {
    provider: P,
    telemetry: TelemetrySink,
}

impl QorHubInspector<DisabledByokProvider> {
    /// Create a 100% offline deterministic Inspector (BYOK disabled, telemetry OFF).
    pub fn new_offline() -> Self {
        Self {
            provider: DisabledByokProvider,
            telemetry: TelemetrySink::new(false),
        }
    }
}

impl<P: ByokProvider> QorHubInspector<P> {
    /// Create an Inspector with an explicit `ByokProvider` and explicit
    /// `telemetry_opt_in` flag (`false` by default for privacy wall).
    pub fn with_provider(provider: P, telemetry_opt_in: bool) -> Self {
        Self {
            provider,
            telemetry: TelemetrySink::new(telemetry_opt_in),
        }
    }

    /// Access queued anonymized telemetry records.
    pub fn telemetry_records(&self) -> &[TelemetryRecord] {
        self.telemetry.records()
    }

    /// Drain queued anonymized telemetry records.
    pub fn drain_telemetry(&mut self) -> Vec<TelemetryRecord> {
        self.telemetry.drain_records()
    }

    /// Whether telemetry opt-in is enabled.
    pub fn telemetry_opt_in(&self) -> bool {
        self.telemetry.is_opt_in()
    }

    /// Inspect a `qor.bundle.v2` artifact strictly read-only.
    ///
    /// 1. Runs `qor_verify_core::verify_bundle_v2` FIRST and locks the
    ///    authoritative deterministic header.
    /// 2. Records closed-enum telemetry (ONLY when `telemetry_opt_in == true`,
    ///    with `tenant_id` stripped).
    /// 3. Builds `SanitizedInspectorPrompt` strictly from sanitized header
    ///    enums/check_ids (zero raw bundle payload or user strings).
    /// 4. Runs optional BYOK commentary through the `MAX_BYOK_ATTEMPTS = 2`
    ///    abstention gate, strict schema validator, and banned-word scrubber.
    pub fn inspect_bundle_v2(&mut self, req: &InspectBundleRequest<'_>) -> InspectorReport {
        let summary = verify_bundle_v2(
            req.bundle_json,
            req.expected_head_sha,
            req.expected_tree_sha256,
            req.key_pin,
            req.policy_json,
        );

        let deterministic = build_deterministic_header(req, &summary);
        self.telemetry
            .record(req.tenant_id, deterministic.failure_class);

        let prompt = SanitizedInspectorPrompt {
            verdict: deterministic.verdict,
            failing_check_ids: deterministic.failing_check_ids.clone(),
            verify_errors: deterministic.verify_errors.clone(),
            missing_or_blank_fields: deterministic.missing_or_blank_fields.clone(),
            failure_class: deterministic.failure_class,
        };

        let byok = run_byok_with_abstention(&mut self.provider, &prompt);

        InspectorReport {
            deterministic,
            commentary: byok.commentary,
            commentary_dropped_reason: byok.dropped_reason,
            byok_attempts_used: byok.attempts_used,
            byok_abstained: byok.abstained,
        }
    }
}
