//! PQ agility + RFC 10073 hybrid verification core — QorHub v2 §2.1/§2.2.
//!
//! Zero-heap and `no_alloc`-compatible (no `alloc` import): `ed25519-strict`,
//! `ml-dsa-44/65/87`, and `mldsa65-ed25519-sha512` are always compiled;
//! `slh-dsa-sha2-*` suites require the `slh` feature (on in `default`).
//!
//! Ed25519 runs exclusively inside this Rust kernel: `verify_strict()` is
//! paired with explicit canonical compressed-A and compressed-R
//! re-encoding checks plus `is_weak()`, rejecting all 14 small-order
//! torsion / non-canonical encodings.
//!
//! RFC 10073 (`mldsa65-ed25519-sha512`): keys are `mldsa65_pk (1952 B) ||
//! ed25519_pk (32 B)`, signatures `mldsa65_sig (3309 B) || ed25519_sig
//! (64 B)`. Both halves sign the 127-byte pre-hashed representative
//! `M' = Prefix || Label || len(ctx) || ctx || SHA-512(msg)` with
//! `ctx = b""` on the wire; ML-DSA-65 verifies with FIPS 204 `ctx = Label`
//! and Ed25519 verifies raw `M'`. Both MUST pass; there is no silent
//! downgrade path.

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use fips204::traits::{SerDes, Verifier as FipsVerifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
#[cfg(feature = "slh")]
use slh_dsa::{Sha2_128s, Sha2_192s, Sha2_256s};
use sha2::{Digest, Sha256, Sha512};

use crate::alg::AlgorithmId;
use crate::error::VerifyError;

/// RFC 10073 domain prefix ("CompositeAlgorithmSignatures2025", 32 B).
pub const RFC10073_DOMAIN: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label ("COMPSIG-MLDSA65-Ed25519-SHA512", 30 B); also the FIPS
/// 204 `ctx` ML-DSA-65 is called with inside the composite.
pub const RFC10073_LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Canonical key thumbprint prefix: `qorkey:sha256:<64 lowercase hex>`.
pub const KEYID_PREFIX: &str = "qorkey:sha256:";
/// Maximum FIPS 204/205 context length.
pub const MAX_CTX: usize = 255;

/// Per-suite verifier handle satisfying the §2.1 `PqVerifier` contract.
pub trait PqVerifier {
    fn algorithm(&self) -> AlgorithmId;
    /// Verifies exact raw bytes (e.g., DSSE PAE or COSE Sig_structure)
    /// with optional application context.
    fn verify_raw(
        &self,
        pk_bytes: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<(), VerifyError>;
    /// Canonical key thumbprint: `SHA-256(u16_be(alg_id) || pk_bytes)`.
    fn key_thumbprint(&self, pk_bytes: &[u8]) -> Result<[u8; 32], VerifyError>;
}

/// Stateless verifier bound to one `AlgorithmId`.
#[derive(Copy, Clone, Debug)]
pub struct Verifier(pub AlgorithmId);

impl Verifier {
    pub const fn new(alg: AlgorithmId) -> Self { Self(alg) }
}

impl PqVerifier for Verifier {
    fn algorithm(&self) -> AlgorithmId { self.0 }
    fn verify_raw(
        &self,
        pk_bytes: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<(), VerifyError> {
        verify(self.0, pk_bytes, msg, ctx, sig)
    }
    fn key_thumbprint(&self, pk_bytes: &[u8]) -> Result<[u8; 32], VerifyError> {
        key_thumbprint(self.0, pk_bytes)
    }
}

/// Verify `sig` over `msg` under `alg`/`pk` with application `ctx`.
/// Length and feature checks run before any decode; both composite halves
/// must pass for `mldsa65-ed25519-sha512`.
pub fn verify(
    alg: AlgorithmId,
    pk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), VerifyError> {
    alg.require_enabled()?;
    if pk.len() != alg.pk_len() { return Err(VerifyError::BadKeyId); }
    if sig.len() != alg.sig_len() { return Err(VerifyError::BadSignature); }
    match alg {
        AlgorithmId::Ed25519Strict => {
            if !ctx.is_empty() { return Err(VerifyError::SchemaError); }
            verify_ed25519_strict(pk, msg, sig)
        }
        AlgorithmId::MlDsa44 => verify_mldsa44(pk, msg, ctx, sig),
        AlgorithmId::MlDsa65 => verify_mldsa65(pk, msg, ctx, sig),
        AlgorithmId::MlDsa87 => verify_mldsa87(pk, msg, ctx, sig),
        AlgorithmId::MlDsa65Ed25519Rfc10073 => verify_composite(pk, msg, ctx, sig),
        #[cfg(feature = "slh")]
        AlgorithmId::SlhDsaSha2_128s => verify_slh128s(pk, msg, ctx, sig),
        #[cfg(feature = "slh")]
        AlgorithmId::SlhDsaSha2_192s => verify_slh192s(pk, msg, ctx, sig),
        #[cfg(feature = "slh")]
        AlgorithmId::SlhDsaSha2_256s => verify_slh256s(pk, msg, ctx, sig),
        #[cfg(not(feature = "slh"))]
        _ => Err(VerifyError::SchemaError),
    }
}

/// Canonical key thumbprint: `SHA-256(u16_be(alg_id) || pk_bytes)`.
pub fn key_thumbprint(alg: AlgorithmId, pk: &[u8]) -> Result<[u8; 32], VerifyError> {
    alg.require_enabled()?;
    if pk.len() != alg.pk_len() { return Err(VerifyError::BadKeyId); }
    let mut h = Sha256::new();
    h.update(alg.id().to_be_bytes());
    h.update(pk);
    Ok(h.finalize().into())
}

/// Write `qorkey:sha256:<64 lowercase hex>` into `out` (78 bytes).
pub fn keyid_ascii(alg: AlgorithmId, pk: &[u8], out: &mut [u8]) -> Result<usize, VerifyError> {
    let tp = key_thumbprint(alg, pk)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if out.len() < KEYID_PREFIX.len() + 64 { return Err(VerifyError::BufferTooSmall); }
    out[..KEYID_PREFIX.len()].copy_from_slice(KEYID_PREFIX.as_bytes());
    for (i, b) in tp.iter().enumerate() {
        out[KEYID_PREFIX.len() + i * 2] = HEX[(b >> 4) as usize];
        out[KEYID_PREFIX.len() + i * 2 + 1] = HEX[(b & 15) as usize];
    }
    Ok(KEYID_PREFIX.len() + 64)
}

/// RFC 10073 §5 message representative:
/// `M' = Prefix(32) || Label(30) || len(ctx)(1) || ctx || SHA-512(msg)(64)`.
/// Returns the written length (`127 + ctx.len()`).
pub fn m_prime(ctx: &[u8], msg: &[u8], out: &mut [u8]) -> Result<usize, VerifyError> {
    if ctx.len() > MAX_CTX { return Err(VerifyError::SchemaError); }
    let need = 32 + 30 + 1 + ctx.len() + 64;
    if out.len() < need { return Err(VerifyError::BufferTooSmall); }
    out[..32].copy_from_slice(RFC10073_DOMAIN);
    out[32..62].copy_from_slice(RFC10073_LABEL);
    out[62] = ctx.len() as u8;
    out[63..63 + ctx.len()].copy_from_slice(ctx);
    out[63 + ctx.len()..need].copy_from_slice(&Sha512::digest(msg));
    Ok(need)
}

/// Streaming `SHA-256` over raw bytes (leaf/dedup inputs never cover raw
/// composite signature bytes — callers pass PAE or canonical payload).
pub fn sha256_32(data: &[u8]) -> [u8; 32] { Sha256::digest(data).into() }

fn verify_ed25519_strict(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    let pk_arr: [u8; 32] = pk.try_into().map_err(|_| VerifyError::BadKeyId)?;
    let sig_arr: [u8; 64] = sig.try_into().map_err(|_| VerifyError::BadSignature)?;
    // Canonical compressed-A: decompress then require byte-identical recompression.
    let a = CompressedEdwardsY(pk_arr);
    let dec = a.decompress().ok_or(VerifyError::BadKeyId)?;
    if dec.compress().to_bytes() != pk_arr { return Err(VerifyError::BadKeyId); }
    // Canonical compressed-R (first half of the signature).
    let mut r_arr = [0u8; 32];
    r_arr.copy_from_slice(&sig_arr[..32]);
    let r = CompressedEdwardsY(r_arr);
    let dec_r = r.decompress().ok_or(VerifyError::BadSignature)?;
    if dec_r.compress().to_bytes() != r_arr { return Err(VerifyError::BadSignature); }
    let vk = EdVerifyingKey::from_bytes(&pk_arr).map_err(|_| VerifyError::BadKeyId)?;
    if vk.is_weak() { return Err(VerifyError::BadKeyId); }
    vk.verify_strict(msg, &EdSignature::from_bytes(&sig_arr))
        .map_err(|_| VerifyError::BadSignature)
}

fn verify_mldsa44(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    if ctx.len() > MAX_CTX { return Err(VerifyError::SchemaError); }
    let pk_arr: [u8; 1312] = pk.try_into().map_err(|_| VerifyError::BadKeyId)?;
    let sig_arr: [u8; 2420] = sig.try_into().map_err(|_| VerifyError::BadSignature)?;
    let vk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| VerifyError::BadKeyId)?;
    if !vk.verify(msg, &sig_arr, ctx) { return Err(VerifyError::BadSignature); }
    Ok(())
}

fn verify_mldsa65(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    if ctx.len() > MAX_CTX { return Err(VerifyError::SchemaError); }
    let pk_arr: [u8; 1952] = pk.try_into().map_err(|_| VerifyError::BadKeyId)?;
    let sig_arr: [u8; 3309] = sig.try_into().map_err(|_| VerifyError::BadSignature)?;
    let vk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| VerifyError::BadKeyId)?;
    if !vk.verify(msg, &sig_arr, ctx) { return Err(VerifyError::BadSignature); }
    Ok(())
}

fn verify_mldsa87(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    if ctx.len() > MAX_CTX { return Err(VerifyError::SchemaError); }
    let pk_arr: [u8; 2592] = pk.try_into().map_err(|_| VerifyError::BadKeyId)?;
    let sig_arr: [u8; 4627] = sig.try_into().map_err(|_| VerifyError::BadSignature)?;
    let vk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| VerifyError::BadKeyId)?;
    if !vk.verify(msg, &sig_arr, ctx) { return Err(VerifyError::BadSignature); }
    Ok(())
}

fn verify_composite(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    // Wire policy: application ctx is empty; the label-bound M' carries
    // domain separation. Any non-empty ctx is a policy mismatch.
    if !ctx.is_empty() { return Err(VerifyError::SchemaError); }
    let (ml_pk, ed_pk) = pk.split_at(1952);
    let (ml_sig, ed_sig) = sig.split_at(3309);
    let mut mp = [0u8; 127];
    let n = m_prime(b"", msg, &mut mp)?;
    // ML-DSA-65 with FIPS 204 ctx = Label AND Ed25519-strict over raw M'.
    // Both halves MUST verify; either failure fails closed.
    verify_mldsa65(ml_pk, &mp[..n], RFC10073_LABEL, ml_sig)?;
    verify_ed25519_strict(ed_pk, &mp[..n], ed_sig)
}

#[cfg(feature = "slh")]
fn verify_slh128s(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    if ctx.len() > MAX_CTX { return Err(VerifyError::SchemaError); }
    let vk = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(pk)
        .map_err(|_| VerifyError::BadKeyId)?;
    let s = slh_dsa::Signature::<Sha2_128s>::try_from(sig)
        .map_err(|_| VerifyError::BadSignature)?;
    vk.try_verify_with_context(msg, ctx, &s).map_err(|_| VerifyError::BadSignature)
}

#[cfg(feature = "slh")]
fn verify_slh192s(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    if ctx.len() > MAX_CTX { return Err(VerifyError::SchemaError); }
    let vk = slh_dsa::VerifyingKey::<Sha2_192s>::try_from(pk)
        .map_err(|_| VerifyError::BadKeyId)?;
    let s = slh_dsa::Signature::<Sha2_192s>::try_from(sig)
        .map_err(|_| VerifyError::BadSignature)?;
    vk.try_verify_with_context(msg, ctx, &s).map_err(|_| VerifyError::BadSignature)
}

#[cfg(feature = "slh")]
fn verify_slh256s(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    if ctx.len() > MAX_CTX { return Err(VerifyError::SchemaError); }
    let vk = slh_dsa::VerifyingKey::<Sha2_256s>::try_from(pk)
        .map_err(|_| VerifyError::BadKeyId)?;
    let s = slh_dsa::Signature::<Sha2_256s>::try_from(sig)
        .map_err(|_| VerifyError::BadSignature)?;
    vk.try_verify_with_context(msg, ctx, &s).map_err(|_| VerifyError::BadSignature)
}
