//! `qor-lounge-a2a` — Layer-4 QorLounge A2A v1.0 governance extension
//! middleware (QorHub v2 Standard §§5.1–5.2).
//!
//! - **Extension negotiation** (`extension`): `AgentCard.capabilities
//!   .extensions[]` + `A2A-Extensions` header; a `required: true`
//!   extension a caller does not support fails closed with
//!   `ExtensionSupportRequiredError`. Core `TASK_STATE_*` states are
//!   never altered; CRATB-Auth / OID4VP / x402 metadata is passthrough.
//! - **PQ Agent Card profile** (`agent_card`): RFC 8785 JCS over the
//!   card excluding `signatures`, RFC 7515 JWS compact signatures
//!   cryptographically checked through `qor-verify-core` (RFC 9964
//!   `ml-dsa-65` or RFC 10073 composite `mldsa65-ed25519-sha512`);
//!   optional ioID / KERI KEL lineage reuses `kel_v2`.
//! - **SoD commit gate** (`sod_gate`): governed transitions into
//!   `TASK_STATE_COMPLETED` require the registered `qor.sod_policy.v1`
//!   seats' `qor.lounge.v1` records bound to one `artifact_sha256`, with
//!   non-overlapping root controller identities (Sybil key-splitting
//!   rejected by root identity, never by `key_id` alone) and
//!   `governance_sig_dsse` `qor.dsse.v2` envelopes whose PAE signatures
//!   are cryptographically checked before payload JSON is parsed.
//!   Every verified signer keyid must be authorized by that seat's
//!   registered `key_ids`, and one signing key can never establish two
//!   seats — disjointness is enforced on verified key material
//!   (`pq::key_thumbprint`), so distinct keyids aliasing one public key
//!   cannot satisfy two seats. High-risk paths / x402 spend above the
//!   autonomous limit pause in `TASK_STATE_AUTH_REQUIRED` under a
//!   domain-separated `action_digest` until an out-of-band human PQ
//!   signature covers the exact bytes; `check_high_risk_gate_signed`
//!   resolves `approver_did` to a trusted human's pinned key and
//!   requires the declared suite to match it.
//! - **Swarm taint** (`swarm_taint`): sender-`qor-witnessd`-signed
//!   `qor.swarm_taint.v1` vectors; monotonic lattice join (max tier,
//!   `allowed_readers` intersection — the same five-level CaMeL lattice
//!   `qor-mcp-proxy` uses via `qor-witnessd::mandate::TAINT_LEVELS`,
//!   never a second table); missing, invalid, unpinned-witness, or
//!   regressed vectors quarantine to tier `3: UNTRUSTED_EXTERNAL`.
//!   Signed ingest resolves the claimed `witness_key_id` + `witness_did`
//!   to the authorized key (`WitnessPin`); derived joined/quarantined
//!   state is marked `swarm_taint::UNSIGNED_DERIVED` until re-signed.
//!
//! `scripts/v2_ref/lounge_a2a_v1_ref.py` (T-0279) is the structural
//! reference this crate mirrors semantics-for-semantics; signature
//! checking lives only in the Rust kernel (`qor-verify-core`).

pub mod agent_card;
pub mod extension;
pub mod outbox;
pub mod sod_gate;
pub mod swarm_taint;

use qor_verify_core::{AlgorithmId, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The registered QorLounge governance A2A extension URI (§5.1).
pub const EXTENSION_URI: &str = "https://qorhub.dev/a2a/extensions/qorlounge-governance/v1";

/// DSSE `payloadType` binding a `qor.lounge.v1` seat record.
pub const LOUNGE_PAYLOAD_TYPE: &[u8] = b"application/vnd.qorhub.lounge.v1+json";
/// DSSE `payloadType` binding a `qor.swarm_taint.v1` vector.
pub const SWARM_TAINT_PAYLOAD_TYPE: &[u8] =
    b"application/vnd.qorhub.swarm_taint.v1+json";
/// DSSE `payloadType` binding a `qor.declassification.v1` `MERGE_AUTHORITY` event (Wave W4).
pub const DECLASSIFICATION_PAYLOAD_TYPE: &[u8] =
    b"application/vnd.qorhub.declassification.v1+json";

/// The four governance seats (`qor.lounge.v1` / `qor.sod_policy.v1`).
pub const ROLES: [&str; 4] = ["BUILDER", "WITNESS", "REVIEWER", "MERGE_AUTHORITY"];
/// Roles a governed commit gate can never drop (the three-role floor).
pub const REQUIRED_COMMIT_ROLES: [&str; 3] = ["BUILDER", "WITNESS", "REVIEWER"];
/// Registered root-controller kinds (`rootController.kind`).
pub const ROOT_KINDS: [&str; 5] =
    ["ioID", "TPM_EK", "TEE_PLATFORM", "SPIFFE_SVID", "KERI_KEL"];
/// Registered anchor rails for `anchor_refs[].rail`.
pub const ANCHOR_RAILS: [&str; 4] = ["c2sp-rekor-v2", "iotex-pqai", "rfc3161", "scitt"];

pub const TASK_STATE_COMPLETED: &str = "TASK_STATE_COMPLETED";
pub const TASK_STATE_AUTH_REQUIRED: &str = "TASK_STATE_AUTH_REQUIRED";

/// Domain separator for the high-risk `action_digest` (§5.2).
pub const ACTION_DIGEST_DOMAIN: &[u8] = b"qor.lounge.action.v1\x00";
/// Domain separator for the reader-ACL digest inside `qor.swarm_taint.v1`.
pub const READER_ACL_DOMAIN: &[u8] = b"qor.swarm_taint.reader_acl.v1\x00";

// ---------------------------------------------------------------------------
// Errors — `code` strings are the normative `qor.lounge`/`qor.sod_policy`/
// `qor.swarm_taint` rejection codes mirrored from `lounge_a2a_v1_ref.py`.
// ---------------------------------------------------------------------------

pub const REJECT_LOUNGE_INVALID: &str = "REJECT_LOUNGE_INVALID";
pub const EXTENSION_SUPPORT_REQUIRED: &str = "ExtensionSupportRequiredError";
pub const REJECT_SOD: &str = "REJECT_SOD";
pub const REJECT_SWARM_TAINT: &str = "REJECT_SWARM_TAINT";
pub const REJECT_MISSING_ROLE: &str = "REJECT_MISSING_ROLE";
pub const REJECT_DUPLICATE_ROLE: &str = "REJECT_DUPLICATE_ROLE";
pub const REJECT_ARTIFACT_MISMATCH: &str = "REJECT_ARTIFACT_MISMATCH";
pub const REJECT_UNREGISTERED_SEAT: &str = "REJECT_UNREGISTERED_SEAT";
pub const REJECT_SEAT_IDENTITY_MISMATCH: &str = "REJECT_SEAT_IDENTITY_MISMATCH";
pub const REJECT_UNREGISTERED_ROOT: &str = "REJECT_UNREGISTERED_ROOT";
pub const REJECT_SYBIL_ROOT_OVERLAP: &str = "REJECT_SYBIL_ROOT_OVERLAP";
pub const REJECT_POLICY_DUPLICATE_SEAT: &str = "REJECT_POLICY_DUPLICATE_SEAT";
pub const REJECT_POLICY_ROOT_OVERLAP: &str = "REJECT_POLICY_ROOT_OVERLAP";
pub const REJECT_POLICY_MISSING_REQUIRED_ROLE: &str =
    "REJECT_POLICY_MISSING_REQUIRED_ROLE";
pub const REJECT_POLICY_MISSING_REQUIRED_SEAT: &str =
    "REJECT_POLICY_MISSING_REQUIRED_SEAT";
pub const REJECT_HOP_DEPTH_REGRESSION: &str = "REJECT_HOP_DEPTH_REGRESSION";
pub const REJECT_APPROVAL_INVALID: &str = "REJECT_APPROVAL_INVALID";
pub const REJECT_ACTION_DIGEST_MISMATCH: &str = "REJECT_ACTION_DIGEST_MISMATCH";
pub const REJECT_APPROVAL_SUITE: &str = "REJECT_APPROVAL_SUITE";
pub const REJECT_APPROVAL_SIGNATURE_LENGTH: &str = "REJECT_APPROVAL_SIGNATURE_LENGTH";
/// Signature/key-side rejections under the crypto layer (kernel failure,
/// unpinned keyid, payload-binding mismatch).
pub const REJECT_SIGNATURE: &str = "REJECT_SIGNATURE_INVALID";
/// Mandate delegation chain replay or PR diff scope enforcement rejection (Wave W3).
pub const REJECT_MANDATE_CHAIN: &str = "REJECT_MANDATE_CHAIN";
/// Human `MERGE_AUTHORITY` declassification verification rejection (Wave W4).
pub const REJECT_DECLASSIFICATION: &str = "REJECT_DECLASSIFICATION";

/// Fail-closed `qor.lounge`/`qor.sod_policy`/`qor.swarm_taint` rejection.
/// `code` carries the normative machine code mirrored by the Python
/// reference and asserted by the vector corpus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoungeError {
    pub code: &'static str,
    pub msg: String,
}

impl LoungeError {
    pub fn new(code: &'static str, msg: impl Into<String>) -> Self {
        Self { code, msg: msg.into() }
    }
}

impl fmt::Display for LoungeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.msg)
    }
}

impl std::error::Error for LoungeError {}

pub type LoungeResult<T> = Result<T, LoungeError>;

pub(crate) fn err<T>(code: &'static str, msg: impl Into<String>) -> LoungeResult<T> {
    Err(LoungeError::new(code, msg))
}

// ---------------------------------------------------------------------------
// Shared structural helpers over `qor_verify_core::Value`.
// ---------------------------------------------------------------------------

pub(crate) fn is_hex64(v: &Value) -> bool {
    matches!(v.as_str(), Some(s) if s.len() == 64
        && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

pub(crate) fn is_b64u(v: &Value) -> bool {
    matches!(v.as_str(), Some(s) if !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

pub(crate) fn is_base10(v: &Value) -> bool {
    matches!(v.as_str(), Some(s)
        if !s.is_empty()
        && (s.len() == 1 || !s.starts_with('0'))
        && s.bytes().all(|b| b.is_ascii_digit()))
}

pub(crate) fn is_nonneg_int(v: &Value) -> bool {
    matches!(v.as_int(), Some(i) if i >= 0)
}

pub(crate) fn is_nonempty_str(v: &Value) -> bool {
    matches!(v.as_str(), Some(s) if !s.is_empty())
}

/// A pinned public key a signature may legitimately verify under.
/// `keyid` is the `qorkey:sha256:<64hex>` envelope identifier when the
/// caller pins DSSE signatures, or an opaque label (e.g. a seat
/// `key_ids` entry or `witness_key_id`) for non-envelope profiles.
#[derive(Debug, Clone)]
pub struct PinnedKey {
    pub alg: AlgorithmId,
    pub public_key: Vec<u8>,
}

/// keyid/`key_id`/`witness_key_id` string → pinned key. Callers populate
/// this from their own trust root (e.g. `.qorhub/` key registry); keys
/// are never derived from the evidence itself. For DSSE envelopes the
/// map key is the full `qorkey:sha256:<64hex>` `keyid` string.
pub type KeyRing = BTreeMap<String, PinnedKey>;

// ---------------------------------------------------------------------------
// Shared DSSE cryptographic primitive: decode + cryptographically verify a
// base64url `qor.dsse.v2` envelope pinned by `payload_type` and `keys`.
// Every presented signature must pass `pq::verify` over the envelope PAE
// before any payload bytes are returned — verification strictly precedes
// payload JSON parsing. Returns the decoded (still unparsed) payload plus
// the keyids that cryptographically verified, so callers can bind the
// signer identity to an authorization (seat `key_ids`, witness pins)
// instead of accepting any ring member.
// ---------------------------------------------------------------------------

pub(crate) fn verify_dsse_b64(
    env_b64: &str,
    payload_type: &[u8],
    keys: &KeyRing,
    fail_code: &'static str,
) -> LoungeResult<(Vec<u8>, BTreeSet<String>)> {
    use qor_verify_core::dsse_v2::{
        b64url_decode, b64url_decoded_len, pae_len, pae_write, parse_envelope,
    };
    use qor_verify_core::{pq, AlgorithmId};

    let raw_len = b64url_decoded_len(env_b64.as_bytes())
        .map_err(|e| LoungeError::new(fail_code, format!("envelope b64: {e:?}")))?;
    let mut raw = vec![0u8; raw_len];
    let n = b64url_decode(env_b64.as_bytes(), &mut raw)
        .map_err(|e| LoungeError::new(fail_code, format!("envelope b64: {e:?}")))?;
    raw.truncate(n);
    let env = parse_envelope(&raw)
        .map_err(|e| LoungeError::new(fail_code, format!("envelope parse: {e:?}")))?;
    if env.payload_type.as_bytes() != payload_type {
        return err(fail_code, "envelope payloadType mismatch");
    }
    let plen = b64url_decoded_len(env.payload_b64.as_bytes())
        .map_err(|e| LoungeError::new(fail_code, format!("payload b64: {e:?}")))?;
    let mut payload = vec![0u8; plen];
    let n = b64url_decode(env.payload_b64.as_bytes(), &mut payload)
        .map_err(|e| LoungeError::new(fail_code, format!("payload b64: {e:?}")))?;
    payload.truncate(n);
    let mut pae = vec![0u8; pae_len(payload_type, &payload)];
    let n = pae_write(payload_type, &payload, &mut pae)
        .map_err(|e| LoungeError::new(fail_code, format!("pae: {e:?}")))?;
    pae.truncate(n);
    let mut signers: BTreeSet<String> = BTreeSet::new();
    for sig in env.signature_iter() {
        let sref = sig
            .map_err(|e| LoungeError::new(fail_code, format!("sig parse: {e:?}")))?;
        let alg = AlgorithmId::from_name(sref.alg).ok_or_else(|| {
            LoungeError::new(fail_code, format!("unknown alg {}", sref.alg))
        })?;
        let slen = b64url_decoded_len(sref.sig_b64.as_bytes())
            .map_err(|e| LoungeError::new(fail_code, format!("sig b64: {e:?}")))?;
        let mut sig = vec![0u8; slen];
        let n = b64url_decode(sref.sig_b64.as_bytes(), &mut sig)
            .map_err(|e| LoungeError::new(fail_code, format!("sig b64: {e:?}")))?;
        sig.truncate(n);
        let pinned = keys.get(sref.keyid).ok_or_else(|| {
            LoungeError::new(REJECT_SIGNATURE, "signature keyid not pinned")
        })?;
        if pinned.alg != alg {
            return err(REJECT_SIGNATURE, "signature alg does not match pin");
        }
        pq::verify(alg, &pinned.public_key, &pae, b"", &sig)
            .map_err(|_| LoungeError::new(REJECT_SIGNATURE, "signature check failed"))?;
        signers.insert(sref.keyid.to_string());
    }
    if signers.is_empty() {
        return err(fail_code, "envelope carries no signatures");
    }
    Ok((payload, signers))
}
