//! `qor.witness.v1` receipt minting as RFC 10073 `qor.dsse.v2` envelopes.
//!
//! Signing is delegated to a `WitnessSigner` — the real daemon binds it to
//! the sealed/hybrid key (TPM/CNG or PKCS11) in later tickets; this core
//! only computes the DSSE PAE, assembles the canonical envelope, and
//! verifies structural invariants. A `MANDATE_VIOLATION_ABORTED` receipt is
//! minted for every side effect denied *before* execution.

use crate::{hex_lower, WitnessError};
use qor_verify_core::{canonicalize, dsse_v2, pae_write, sha256_32, Value};

/// `qor.witness.v1` payloadType carried by the receipt envelope.
pub const WITNESS_PAYLOAD_TYPE: &str = "application/vnd.qorhub.witness.v1+json";

/// Pluggable signer boundary: the daemon supplies a hardware-backed or
/// software signer; the core never holds key material of its own.
pub trait WitnessSigner {
    /// DSSE `alg` label (e.g. `"mldsa65-ed25519-sha512"`).
    fn alg(&self) -> &str;
    /// `qorkey:sha256:` thumbprint of the signing key.
    fn keyid(&self) -> &str;
    /// Sign the RFC 10073 PAE for `payload`, returning raw signature bytes.
    fn sign(&self, pae: &[u8]) -> Result<Vec<u8>, WitnessError>;
}

/// Fields composing a `qor.witness.v1` receipt object.
#[derive(Clone, Debug)]
pub struct ReceiptFields {
    pub tree_pre: [u8; 32],
    pub tree_post: [u8; 32],
    pub tree_products: [u8; 32],
    pub argv: Vec<String>,
    /// `None` for `MANDATE_VIOLATION_ABORTED` (pre-execution denial).
    pub exit_code: Option<i64>,
    pub stdout_sha256: [u8; 32],
    pub stderr_sha256: [u8; 32],
    pub mandate_sha256: [u8; 32],
    pub host_epoch: u64,
    pub epoch_hop_seq: u64,
    pub monotonic_source: &'static str,
    pub sandbox_profile: String,
    pub outcome: &'static str,
}

fn json_str(s: &str) -> Value {
    Value::String(s.to_string())
}

/// Assemble the canonical `qor.witness.v1` receipt object bytes.
pub fn receipt_value(f: &ReceiptFields) -> Value {
    let hex = |b: &[u8; 32]| json_str(&hex_lower(b));
    Value::Object(vec![
        ("schema".into(), json_str("qor.witness.v1")),
        ("tree:pre".into(), hex(&f.tree_pre)),
        ("tree:post".into(), hex(&f.tree_post)),
        ("tree:products".into(), hex(&f.tree_products)),
        (
            "argv".into(),
            Value::Array(f.argv.iter().map(|a| json_str(a)).collect()),
        ),
        (
            "exit_code".into(),
            f.exit_code.map_or(Value::Null, Value::Int),
        ),
        ("stdout_sha256".into(), hex(&f.stdout_sha256)),
        ("stderr_sha256".into(), hex(&f.stderr_sha256)),
        ("mandate_sha256".into(), hex(&f.mandate_sha256)),
        ("host_epoch".into(), json_str(&f.host_epoch.to_string())),
        ("epoch_hop_seq".into(), Value::Int(f.epoch_hop_seq as i64)),
        ("monotonic_source".into(), json_str(f.monotonic_source)),
        ("sandbox_profile".into(), json_str(&f.sandbox_profile)),
        ("outcome".into(), json_str(f.outcome)),
    ])
}

fn b64url_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::with_capacity(data.len() * 4 / 3 + 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        s.push(T[(b[0] >> 2) as usize] as char);
        s.push(T[((b[0] << 4 | b[1] >> 4) & 63) as usize] as char);
        if c.len() > 1 {
            s.push(T[((b[1] << 2 | b[2] >> 6) & 63) as usize] as char);
        }
        if c.len() > 2 {
            s.push(T[(b[2] & 63) as usize] as char);
        }
    }
    s
}

/// Mint a `qor.dsse.v2` envelope carrying a `qor.witness.v1` receipt.
/// Returns canonical envelope bytes and the sha256 of the receipt payload.
pub fn mint_receipt_envelope(
    fields: &ReceiptFields,
    signer: &dyn WitnessSigner,
) -> Result<(Vec<u8>, [u8; 32]), WitnessError> {
    // Structural self-check before signing (mirrors the validator).
    crate::mandate::validate_receipt(&receipt_value(fields))?;
    let payload = canonicalize(&receipt_value(fields));
    let payload_sha = sha256_32(&payload);

    // RFC 10073 PAE over the payload *bytes* (payloadType = qor.witness.v1).
    let mut pae = vec![0u8; dsse_v2::pae_len(
        WITNESS_PAYLOAD_TYPE.as_bytes(),
        &payload,
    )];
    let n = pae_write(WITNESS_PAYLOAD_TYPE.as_bytes(), &payload, &mut pae)?;
    pae.truncate(n);
    let sig = signer.sign(&pae)?;

    let env = Value::Object(vec![
        ("envelopeVersion".into(), json_str(dsse_v2::ENVELOPE_VERSION_V2)),
        ("payload".into(), json_str(&b64url_encode(&payload))),
        ("payloadEncoding".into(), json_str(dsse_v2::PAYLOAD_ENCODING_B64URL)),
        ("payloadType".into(), json_str(WITNESS_PAYLOAD_TYPE)),
        (
            "signatures".into(),
            Value::Array(vec![Value::Object(vec![
                ("alg".into(), json_str(signer.alg())),
                ("keyid".into(), json_str(signer.keyid())),
                ("sig".into(), json_str(&b64url_encode(&sig))),
            ])]),
        ),
    ]);
    let env_bytes = canonicalize(&env);
    // Self-verify: the minted envelope must parse back cleanly.
    let _ = dsse_v2::parse_envelope(&env_bytes)?;
    Ok((env_bytes, payload_sha))
}

/// Mint a `MANDATE_VIOLATION_ABORTED` receipt for a pre-execution denial:
/// `exit_code` is null and the tree roots echo the measured `tree:pre`.
pub fn aborted_fields(
    tree_pre: &crate::tree_hash::TreeRoot,
    argv: &[String],
    mandate_sha256: [u8; 32],
    host_epoch: u64,
    epoch_hop_seq: u64,
    monotonic_source: &'static str,
    sandbox_profile: &str,
) -> ReceiptFields {
    ReceiptFields {
        tree_pre: tree_pre.root,
        tree_post: tree_pre.root, // never executed — post mirrors pre
        tree_products: qor_verify_core::empty_root(),
        argv: argv.to_vec(),
        exit_code: None,
        stdout_sha256: sha256_32(&[]),
        stderr_sha256: sha256_32(&[]),
        mandate_sha256,
        host_epoch,
        epoch_hop_seq,
        monotonic_source,
        sandbox_profile: sandbox_profile.to_string(),
        outcome: "MANDATE_VIOLATION_ABORTED",
    }
}
