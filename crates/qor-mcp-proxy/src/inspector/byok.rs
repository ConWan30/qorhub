//! Sanitized BYOK prompt, strict commentary schema, and Bad-BYOK abstention gate
//! (Phase 2A, Appendix C Rails 2 & 3).
//!
//! Security invariants:
//! - `SanitizedInspectorPrompt` accepts ONLY closed verifier tokens (`VerdictCode`,
//!   sanitized `check_id`s, `VerifyError` enum codes, static missing-field names,
//!   and closed `FailureClassId`). Raw bundle JSON, file paths, commit text, and
//!   untrusted strings can never enter the prompt.
//! - BYOK commentary is strictly `authoritative: false`, bound only to `check_id`s
//!   emitted by `qor-verify-core`, forbids any verdict/status override field, and
//!   must pass the deterministic banned-word scrubber.
//! - `MAX_BYOK_ATTEMPTS = 2`: after 2 failed/rejected attempts, hard abstain and
//!   return deterministic-only output.

use crate::inspector::failure_class::FailureClassId;
use crate::inspector::scrubber::contains_banned_word;
use qor_verify_core::{canonicalize, parse_strict, Value, VerdictCode};
use std::collections::BTreeSet;

/// Hard retry cap for BYOK commentary generation (Appendix C Rail 3).
pub const MAX_BYOK_ATTEMPTS: u8 = 2;

/// Maximum commentary entries accepted in a single BYOK response.
pub const MAX_COMMENTARY_ITEMS: usize = 32;

/// Maximum UTF-8 byte length per commentary explanation or hint.
pub const MAX_EXPLANATION_BYTES: usize = 1024;

/// Static notice stamped onto every accepted BYOK commentary block.
pub const NON_AUTHORITATIVE_NOTICE: &str =
    "NON-AUTHORITATIVE read-only BYOK commentary bound strictly to deterministic check_ids. The deterministic verdict header above is the sole source of truth.";

/// Keys that indicate an attempted status or verdict override in BYOK JSON.
const FORBIDDEN_OVERRIDE_KEYS: &[&str] = &[
    "verdict",
    "status",
    "pass",
    "passed",
    "approved",
    "authoritative",
    "override",
    "decision",
    "result",
    "ok",
];

/// Sanitized prompt payload passed to a `ByokProvider`.
///
/// Contains strictly deterministic verifier enums and check identifiers —
/// never raw receipt payloads, file paths, commit messages, or user text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SanitizedInspectorPrompt {
    pub verdict: VerdictCode,
    pub failing_check_ids: Vec<String>,
    pub verify_errors: Vec<&'static str>,
    pub missing_or_blank_fields: Vec<&'static str>,
    pub failure_class: FailureClassId,
}

impl SanitizedInspectorPrompt {
    /// Serialize the sanitized prompt into canonical JSON for a BYOK adapter.
    pub fn to_prompt_json(&self) -> String {
        let val = Value::Object(vec![
            (
                String::from("failure_class"),
                Value::String(String::from(self.failure_class.id())),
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
                String::from("missing_or_blank_fields"),
                Value::Array(
                    self.missing_or_blank_fields
                        .iter()
                        .map(|s| Value::String(String::from(*s)))
                        .collect(),
                ),
            ),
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
        ]);
        String::from_utf8(canonicalize(&val)).unwrap_or_else(|_| String::from("{}"))
    }
}

/// One typed commentary item bound strictly to a deterministic `check_id`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckCommentaryItem {
    pub check_id: String,
    pub explanation: String,
    pub remediation_hint: Option<String>,
}

impl CheckCommentaryItem {
    pub fn to_value(&self) -> Value {
        let mut fields = vec![
            (
                String::from("check_id"),
                Value::String(self.check_id.clone()),
            ),
            (
                String::from("explanation"),
                Value::String(self.explanation.clone()),
            ),
        ];
        if let Some(hint) = &self.remediation_hint {
            fields.push((
                String::from("remediation_hint"),
                Value::String(hint.clone()),
            ));
        }
        Value::Object(fields)
    }
}

/// Validated, scrubbed, strictly non-authoritative BYOK commentary block.
///
/// Export boundary: this struct is display-only response metadata and must
/// never be hashed, signed, or embedded into any receipt or bundle export.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NonAuthoritativeCommentary {
    authoritative: bool,
    pub notice: &'static str,
    pub items: Vec<CheckCommentaryItem>,
}

impl NonAuthoritativeCommentary {
    fn new_validated(items: Vec<CheckCommentaryItem>) -> Self {
        Self {
            authoritative: false,
            notice: NON_AUTHORITATIVE_NOTICE,
            items,
        }
    }

    /// Always `false`: BYOK commentary is never authoritative.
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
                String::from("items"),
                Value::Array(self.items.iter().map(CheckCommentaryItem::to_value).collect()),
            ),
            (
                String::from("notice"),
                Value::String(String::from(self.notice)),
            ),
        ])
    }
}

/// Machine-readable reason why BYOK commentary was dropped or omitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommentaryDropReason {
    ByokDisabled,
    ProviderError,
    MalformedJson,
    SchemaViolation,
    ForbiddenVerdictOverride,
    UnknownCheckId,
    BannedWordDetected,
}

impl CommentaryDropReason {
    pub const fn code(self) -> &'static str {
        match self {
            Self::ByokDisabled => "BYOK_DISABLED",
            Self::ProviderError => "BYOK_PROVIDER_ERROR",
            Self::MalformedJson => "BYOK_MALFORMED_JSON",
            Self::SchemaViolation => "BYOK_SCHEMA_VIOLATION",
            Self::ForbiddenVerdictOverride => "BYOK_FORBIDDEN_VERDICT_OVERRIDE",
            Self::UnknownCheckId => "BYOK_UNKNOWN_CHECK_ID",
            Self::BannedWordDetected => "BYOK_BANNED_WORD_DETECTED",
        }
    }
}

/// Pluggable BYOK inference provider seam.
///
/// The default implementation (`DisabledByokProvider`) is 100% offline and
/// makes zero network calls.
pub trait ByokProvider {
    /// Whether this provider is configured and enabled.
    fn is_enabled(&self) -> bool {
        true
    }

    /// Generate raw JSON commentary from a sanitized prompt.
    fn generate_commentary(
        &mut self,
        prompt: &SanitizedInspectorPrompt,
    ) -> Result<String, &'static str>;
}

impl<T: ByokProvider + ?Sized> ByokProvider for &mut T {
    fn is_enabled(&self) -> bool {
        (**self).is_enabled()
    }

    fn generate_commentary(
        &mut self,
        prompt: &SanitizedInspectorPrompt,
    ) -> Result<String, &'static str> {
        (**self).generate_commentary(prompt)
    }
}

/// Default 100% offline deterministic provider (zero network egress).
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledByokProvider;

impl ByokProvider for DisabledByokProvider {
    fn is_enabled(&self) -> bool {
        false
    }

    fn generate_commentary(
        &mut self,
        _prompt: &SanitizedInspectorPrompt,
    ) -> Result<String, &'static str> {
        Err("BYOK disabled")
    }
}

/// Outcome of running the BYOK abstention gate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ByokOutcome {
    pub commentary: Option<NonAuthoritativeCommentary>,
    pub dropped_reason: Option<CommentaryDropReason>,
    pub attempts_used: u8,
    pub abstained: bool,
}

fn is_forbidden_override_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    FORBIDDEN_OVERRIDE_KEYS.iter().any(|k| *k == lower)
}

fn is_forbidden_control_char(ch: char) -> bool {
    let cp = ch as u32;
    (cp < 0x20 && ch != '\n' && ch != '\t')
        || cp == 0x7f
        || (0x80..=0x9f).contains(&cp)
        || matches!(
            ch,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
}

fn validate_text_field(text: &str) -> Result<(), CommentaryDropReason> {
    if text.trim().is_empty() || text.len() > MAX_EXPLANATION_BYTES {
        return Err(CommentaryDropReason::SchemaViolation);
    }
    if text.chars().any(is_forbidden_control_char) {
        return Err(CommentaryDropReason::SchemaViolation);
    }
    if contains_banned_word(text).is_some() {
        return Err(CommentaryDropReason::BannedWordDetected);
    }
    Ok(())
}

/// Strictly validate and scrub a raw BYOK JSON response against the exact
/// `allowed_check_ids` emitted by `qor-verify-core`.
pub fn validate_byok_response(
    raw_json: &str,
    allowed_check_ids: &[String],
) -> Result<NonAuthoritativeCommentary, CommentaryDropReason> {
    let root = parse_strict(raw_json.as_bytes()).map_err(|_| CommentaryDropReason::MalformedJson)?;
    let Value::Object(top_entries) = &root else {
        return Err(CommentaryDropReason::SchemaViolation);
    };

    // First scan for forbidden verdict/status override keys so the exact reason is reported.
    for (k, _) in top_entries {
        if is_forbidden_override_key(k) {
            return Err(CommentaryDropReason::ForbiddenVerdictOverride);
        }
    }
    // Top-level object must contain strictly "items".
    if top_entries.len() != 1 || top_entries[0].0 != "items" {
        return Err(CommentaryDropReason::SchemaViolation);
    }

    let Some(items_arr) = root.get("items").and_then(Value::as_array) else {
        return Err(CommentaryDropReason::SchemaViolation);
    };
    if items_arr.is_empty() || items_arr.len() > MAX_COMMENTARY_ITEMS {
        return Err(CommentaryDropReason::SchemaViolation);
    }

    let mut parsed_items = Vec::with_capacity(items_arr.len());
    let mut seen_check_ids: BTreeSet<&str> = BTreeSet::new();
    for item_val in items_arr {
        let Value::Object(entries) = item_val else {
            return Err(CommentaryDropReason::SchemaViolation);
        };
        for (k, _) in entries {
            if is_forbidden_override_key(k) {
                return Err(CommentaryDropReason::ForbiddenVerdictOverride);
            }
            if k != "check_id" && k != "explanation" && k != "remediation_hint" {
                return Err(CommentaryDropReason::SchemaViolation);
            }
        }

        let Some(check_id) = item_val.get("check_id").and_then(Value::as_str) else {
            return Err(CommentaryDropReason::SchemaViolation);
        };
        if !allowed_check_ids.iter().any(|allowed| allowed == check_id) {
            return Err(CommentaryDropReason::UnknownCheckId);
        }
        if !seen_check_ids.insert(check_id) {
            return Err(CommentaryDropReason::SchemaViolation);
        }

        let Some(explanation) = item_val.get("explanation").and_then(Value::as_str) else {
            return Err(CommentaryDropReason::SchemaViolation);
        };
        validate_text_field(explanation)?;

        let remediation_hint = match item_val.get("remediation_hint") {
            None => None,
            Some(Value::String(s)) => {
                validate_text_field(s)?;
                Some(s.clone())
            }
            Some(_) => return Err(CommentaryDropReason::SchemaViolation),
        };

        parsed_items.push(CheckCommentaryItem {
            check_id: String::from(check_id),
            explanation: String::from(explanation),
            remediation_hint,
        });
    }

    Ok(NonAuthoritativeCommentary::new_validated(parsed_items))
}

/// Execute the BYOK commentary call with the hard `MAX_BYOK_ATTEMPTS = 2`
/// abstention gate.
pub fn run_byok_with_abstention(
    provider: &mut dyn ByokProvider,
    prompt: &SanitizedInspectorPrompt,
) -> ByokOutcome {
    if !provider.is_enabled() {
        return ByokOutcome {
            commentary: None,
            dropped_reason: Some(CommentaryDropReason::ByokDisabled),
            attempts_used: 0,
            abstained: false,
        };
    }

    if prompt.failing_check_ids.is_empty() {
        return ByokOutcome {
            commentary: None,
            dropped_reason: None,
            attempts_used: 0,
            abstained: false,
        };
    }

    let mut last_reason = CommentaryDropReason::ProviderError;
    for attempt in 1..=MAX_BYOK_ATTEMPTS {
        match provider.generate_commentary(prompt) {
            Ok(raw) => match validate_byok_response(&raw, &prompt.failing_check_ids) {
                Ok(commentary) => {
                    return ByokOutcome {
                        commentary: Some(commentary),
                        dropped_reason: None,
                        attempts_used: attempt,
                        abstained: false,
                    };
                }
                Err(reason) => {
                    last_reason = reason;
                }
            },
            Err(_) => {
                last_reason = CommentaryDropReason::ProviderError;
            }
        }
    }

    ByokOutcome {
        commentary: None,
        dropped_reason: Some(last_reason),
        attempts_used: MAX_BYOK_ATTEMPTS,
        abstained: true,
    }
}
