//! QorTrio secondary showcase (QorHub v2 Standard §6.3).
//!
//! Wires the physical-telemetry capture stack onto the existing
//! `qor-verify-core` v2 kernel. All hashing, Merkle, and signature
//! primitives are the kernel's; the single local traversal is the
//! documented RFC 6962 audit-path composition in `qorcap_merkle_seal`
//! (path generation + fold built on `merkle_leaf`/`merkle_node` —
//! the kernel ships no audit-path implementation):
//!
//! - [`qorcap_merkle_seal`]: QorCap `manifest.jsonl` (60 FPS fMP4
//!   segments) + `inputs.jsonl` (1 kHz listen-only DualSense Edge HID
//!   chunks) compile into a `qor.session.v2` RFC 6962 Merkle session
//!   seal, past the legacy 16-entry / 64 KiB cap, with RFC 6962
//!   §2.1.4.2 audit-path inclusion checks.
//! - [`qortime_hybrid_stamp`]: QorTime `hash_stamp.v1` shape evolved to
//!   a dual-signed RFC 10073 `mldsa65-ed25519-sha512` stamp carrying
//!   hash-only digests; an optional anchor reference is evidence only
//!   and never inflates the verdict.
//! - [`qorstream_c2pa_sidecar`]: QorStream scrubbed clips optionally
//!   emit a `c2pa.hash.bmff.v2/v3` structural sidecar manifest.
//!
//! Every check fails closed on exact `VerifyError` codes. This is a
//! showcase crate: it performs no network I/O, no chain calls, and no
//! live anchoring.

pub mod qorcap_merkle_seal;
pub mod qorstream_c2pa_sidecar;
pub mod qortime_hybrid_stamp;

pub use qorcap_merkle_seal::{
    check_inclusion, closing_seal_payload, compile_entries, inclusion_path, parse_entry,
    EntryKind, QorcapEntry, QorcapSessionSeal, QORCAP_ENTRY_PAYLOAD_TYPE,
};
pub use qorstream_c2pa_sidecar::{
    check_c2pa_sidecar, emit_c2pa_sidecar, BmffBoxHash, C2paSidecarSummary,
    C2PA_HASH_ALG, C2PA_LABEL_V2, C2PA_LABEL_V3, C2PA_SIDECAR_SCHEMA,
};
pub use qortime_hybrid_stamp::{
    anchor_ref_value, assemble_stamp, compute_stamp_id, signing_message,
    unsigned_payload_value, verify_hybrid_stamp, HybridStampSummary, ANCHOR_RAIL_A,
    ANCHOR_RAIL_B, HYBRID_STAMP_ALG, HYBRID_STAMP_CLAIMS, HYBRID_STAMP_ID_LABEL,
    HYBRID_STAMP_SCHEMA, HYBRID_STAMP_SIG_LABEL,
};
