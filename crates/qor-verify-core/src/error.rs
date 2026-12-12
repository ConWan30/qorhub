use core::fmt;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifyError {
    BomForbidden,
    CrForbidden,
    DuplicateKey,
    FloatForbidden,
    IntOutOfRange,
    JsonParseError,
    NanOrInfinityForbidden,
    NegativeZeroForbidden,
    NonCanonicalBytes,
    BadKeyId,
    VerdictUnmappedExit,
    ContractSchemaInvalid,
    ContractBadVerdict,
    ContractBadExitCode,
    ContractPinExpired,
    ContractPinInvalid,
    RoleKeyMismatch,
    NoTrustRoot,
    PrevHashMismatch,
    BadSignature,
    SchemaError,
    TruncatedLog,
    SeqGap,
    CrInLog,
    NonCanonicalLine,
    ParseError,
    RawBiometricForbidden,
    ParentHashMismatch,
    SidecarSchemaInvalid,
    ClockSyncInvalid,
    ImuPrivacyInvalid,
    CorrelationInvalid,
    PinnedPubkeyInvalid,
    PinnedParentInvalid,
}

impl VerifyError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::BomForbidden => "BOM_FORBIDDEN",
            Self::CrForbidden => "CR_FORBIDDEN",
            Self::DuplicateKey => "DUPLICATE_KEY",
            Self::FloatForbidden => "FLOAT_FORBIDDEN",
            Self::IntOutOfRange => "INT_OUT_OF_RANGE",
            Self::JsonParseError => "JSON_PARSE_ERROR",
            Self::NanOrInfinityForbidden => "NAN_OR_INFINITY_FORBIDDEN",
            Self::NegativeZeroForbidden => "NEGATIVE_ZERO_FORBIDDEN",
            Self::NonCanonicalBytes => "NON_CANONICAL_BYTES",
            Self::BadKeyId => "BAD_KEY_ID",
            Self::VerdictUnmappedExit => "VERDICT_UNMAPPED_EXIT",
            Self::ContractSchemaInvalid => "CONTRACT_SCHEMA_INVALID",
            Self::ContractBadVerdict => "CONTRACT_BAD_VERDICT",
            Self::ContractBadExitCode => "CONTRACT_BAD_EXIT_CODE",
            Self::ContractPinExpired => "INTERFACE_CONTRACT_PIN_EXPIRED",
            Self::ContractPinInvalid => "INTERFACE_CONTRACT_PIN_INVALID",
            Self::RoleKeyMismatch => "INTERFACE_ROLE_KEY_MISMATCH",
            Self::NoTrustRoot => "NO_TRUST_ROOT",
            Self::PrevHashMismatch => "PREV_HASH_MISMATCH",
            Self::BadSignature => "BAD_SIGNATURE",
            Self::SchemaError => "SCHEMA_ERROR",
            Self::TruncatedLog => "TRUNCATED_LOG",
            Self::SeqGap => "SEQ_GAP",
            Self::CrInLog => "CR_IN_LOG",
            Self::NonCanonicalLine => "NON_CANONICAL_LINE",
            Self::ParseError => "PARSE_ERROR",
            Self::RawBiometricForbidden => "RAW_BIOMETRIC_FORBIDDEN",
            Self::ParentHashMismatch => "PARENT_HASH_MISMATCH",
            Self::SidecarSchemaInvalid => "SIDECAR_SCHEMA_INVALID",
            Self::ClockSyncInvalid => "CLOCK_SYNC_INVALID",
            Self::ImuPrivacyInvalid => "IMU_PRIVACY_INVALID",
            Self::CorrelationInvalid => "CORRELATION_INVALID",
            Self::PinnedPubkeyInvalid => "PINNED_PUBKEY_INVALID",
            Self::PinnedParentInvalid => "PINNED_PARENT_INVALID",
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.code()) }
}
