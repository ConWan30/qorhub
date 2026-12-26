#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod alg;
#[cfg(feature = "alloc")]
pub mod anchor_v2;
#[cfg(feature = "alloc")]
pub mod bundle;
#[cfg(feature = "alloc")]
pub mod chain;
pub mod dsse_v2;
pub mod error;
#[cfg(feature = "alloc")]
pub mod hash_stamp;
#[cfg(feature = "alloc")]
pub mod jcs;
pub mod jcs_v2;
pub mod kel_v2;
#[cfg(feature = "alloc")]
pub mod keys;
pub mod mandate;
pub mod merkle_v2;
pub mod pq;
#[cfg(feature = "alloc")]
pub mod receipt;
#[cfg(feature = "alloc")]
pub mod sd_jwt_v2;
pub mod session_v2;
#[cfg(feature = "alloc")]
pub mod sidecar;
#[cfg(feature = "alloc")]
pub mod stark_policy_v2;
#[cfg(feature = "alloc")]
pub mod vectors;
#[cfg(feature = "alloc")]
pub mod vectors_v2;
pub mod verdict_v2;
#[cfg(feature = "alloc")]
pub mod witness;

pub use alg::AlgorithmId;
#[cfg(feature = "alloc")]
pub use anchor_v2::{
    anchor_outcome, b64_decode_strict, b64_encode, check_cosignature, check_outbox_split_view,
    check_split_view,
    compute_key_id, cosig_body_len, cosig_pk_len, cross_check_outbox_checkpoint,
    ed25519_cosigned_message,
    evaluate_anchor_policy, evaluate_anchor_policy_structural, grade_chain_with_anchor,
    mldsa44_cosigned_message, parse_anchor_doc,
    parse_anchor_policy, parse_checkpoint, validate_cose_receipt, validate_hash_envelope,
    verify_checkpoint_signature, verify_checkpoint_witnesses, AnchorDoc, AnchorPolicy,
    AnchorQuorum, AnchorReceipt, AnchorSummary, Checkpoint, CheckpointSig, CoseReceiptInfo,
    HashEnvelopeInfo, OutboxCheckpointStatus, OutboxEnvelopeSummary, OutboxSplitViewError,
    SplitViewConflict, SplitViewKind, TrustedWitness, COSE_ALG_MLDSA65, MAX_SPLIT_VIEW_SCAN,
    PAYLOAD_HASH_ALG_SHA256,
    RAIL_B_CHAINS, SESSION_CONTENT_TYPE, SIG_TYPE_ED25519, SIG_TYPE_MLDSA44,
};
#[cfg(feature = "alloc")]
pub use bundle::{
    bundle_v2_summary_json, verify_bundle_v1, verify_bundle_v2, BundleSummary, BundleV2Summary,
    BUNDLE_SCHEMA_V1, BUNDLE_SCHEMA_V2,
};
#[cfg(feature = "alloc")]
pub use chain::{verify_log_chain, RoleKey};
pub use dsse_v2::{
    b64url_decode, b64url_decoded_len, extract_prev_pae_sha256, pae_len, pae_sha256, pae_write,
    parse_envelope, parse_hex_sha256_field, verify_pae_chain, verify_pae_ed25519,
    verify_prev_pae_chain_link, EnvelopeRef, SignatureIter, SignatureRef, ENVELOPE_VERSION_V2,
    GENESIS_PREV_PAE_SHA256, LOUNGE_INBOX_PAYLOAD_TYPE, LOUNGE_INBOX_SCHEMA,
    PAYLOAD_ENCODING_B64URL,
};
pub use error::VerifyError;
#[cfg(feature = "alloc")]
pub use hash_stamp::{
    frame_domain_message, verify_hash_stamp_v1, HashStampSummary, HASH_STAMP_CLAIMS,
    HASH_STAMP_ID_LABEL, HASH_STAMP_SCHEMA_V1, HASH_STAMP_SIG_LABEL,
};
#[cfg(feature = "alloc")]
pub use jcs::{canonicalize, parse_strict, sha256_hex, validate_key_id, Value};
pub use jcs_v2::{
    canonicalize_v2_into, find_field_v2, parse_u64_decimal_str, require_decimal_u64_field_v2,
    u64_to_ascii, utf16_key_cmp, validate_ascii_keys_v2, validate_decimal_u64_fields_v2,
    validate_outbox_payload_v2, validate_v2, FieldStatus, MAX_MEMBERS, OUTBOX_COUNTER_FIELDS,
};
pub use kel_v2::{
    bind_outbox_kel_seq, detect_kel_duplicity, detect_outbox_kel_duplicity, kel_event_digest,
    validate_kel_event, verify_kel_chain, KelDuplicityEvidence, KelEvent, KelEventType,
    OutboxKelBinding, KEL_SCHEMA, MAX_KEL_DUPLICITY_SCAN, MAX_KEL_EVENT, MAX_KEL_EVENTS, MAX_SCID,
};
pub use mandate::{
    check_attenuation, check_mandate_policy, check_path_allowed, check_root_mandate,
    glob_is_subset_of, glob_matches_path, glob_overlaps_hard_denied, glob_static_prefix, globs_intersect_ci,
    is_hard_denied_path, validate_canonical_glob, validate_canonical_rel_path, MandateError,
    MandateScope, HARD_DENIED_GLOBS, MAX_MANDATE_CHAIN_DEPTH, MAX_PATH_SEGMENTS,
};
#[cfg(feature = "alloc")]
pub use mandate::{parse_mandate_v1, replay_mandate_chain_against_paths, OwnedMandate};
pub use merkle_v2::{
    empty_root, merkle_leaf, merkle_node, merkle_root, seal_due, MerkleStack, SEAL_INTERVAL,
};
#[cfg(feature = "alloc")]
pub use keys::{parse_key_manifest_v1, KeyManifest, KEYS_MANIFEST_SCHEMA_V1};
pub use pq::{
    key_thumbprint, keyid_ascii, m_prime, sha256_32, verify, PqVerifier, Verifier,
    KEYID_PREFIX, MAX_CTX, RFC10073_DOMAIN, RFC10073_LABEL,
};
#[cfg(feature = "alloc")]
pub use receipt::{verify_receipt_v0, ReceiptSummary, ReceiptVerdict};
#[cfg(feature = "alloc")]
pub use sd_jwt_v2::{
    sd_jwt_jws_alg, verify_sd_jwt_v2, KbExpectations, SdJwtError, SdJwtExpectations,
    SdJwtOutcome, MAX_SD_JWT_DISCLOSURES, MAX_SD_JWT_PRESENTATION_BYTES,
    SD_JWT_KB_IAT_FUTURE_SKEW_SECS, SD_JWT_PASS_CODE,
};
pub use session_v2::{
    outbox_fold_digest, KeyCache, KeyCacheStats, SessionVerifierV2, OUTBOX_LEAF_DOMAIN,
    SESSION_SCHEMA,
};
#[cfg(feature = "alloc")]
pub use sidecar::{verify_sidecar_v1, SidecarSummary, SidecarVerdict};
#[cfg(feature = "alloc")]
pub use stark_policy_v2::{
    verify_stark_policy_v2, StarkPolicyError, StarkPolicySummary, STARK_FIELD_ID,
    STARK_HASH_ID, STARK_POLICY_PASS_CODE, STARK_PROOF_SYSTEM,
};
#[cfg(feature = "alloc")]
pub use vectors_v2::{evaluate_all, hop_pae_sha256, EvalOutcome, PAYLOAD_TYPES_V2};
pub use verdict_v2::{
    derive_verdict, grade_chain, grade_chain_anchored, grade_outbox_chain, map_outbox_fault,
    AnchorOutcome, OutboxFault, VerdictCode, VERDICT_SCHEMA,
};
#[cfg(feature = "alloc")]
pub use witness::{
    verify_witness_report_v0, verify_witness_v0, WitnessReportStatus, WitnessReportSummary,
    WitnessSummary, WITNESS_REPORT_SCHEMA_V0, WITNESS_SCHEMA_V0,
};
