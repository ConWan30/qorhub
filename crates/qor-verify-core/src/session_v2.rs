//! Streaming `qor.session.v2` verifier — RFC 6962 Merkle-compacted
//! session seals (QorHub v2 §2.3).
//!
//! Hops arrive as `pae_sha256` leaf digests (raw composite signature
//! bytes are never hashed). A hybrid PQ seal is due every
//! `SEAL_INTERVAL = 64` hops and unconditionally on close — no
//! `16`-entry / `64 KiB` caps: the session state is O(log n).
//!
//! Directive 4: `KeyCache` keeps bounded per-`keyid` decoded/expanded
//! verifying keys (the `~43 KiB` ML-DSA `Â` matrix is expanded once per
//! unique key, not per seal). Keys enter the cache only after their
//! `qorkey:sha256:` thumbprint checks out against the presented pk
//! bytes, and the cache lives and dies with the `SessionVerifierV2`
//! — zero cross-session state leaks.

use core::str;

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use fips204::traits::{SerDes, Verifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};

use crate::alg::AlgorithmId;
use crate::dsse_v2::pae_write;
use crate::error::VerifyError;
use crate::jcs_v2::{find_field_v2, FieldStatus};
use crate::merkle_v2::{seal_due, MerkleStack};
use crate::pq::{key_thumbprint, m_prime, RFC10073_LABEL};

pub const SESSION_SCHEMA: &str = "qor.session.v2";
pub const SESSION_PAYLOAD_TYPE: &[u8] = b"application/vnd.qorhub.session.v2+json";
/// Bounded per-keyid expanded-key slots (LRU evict on overflow).
pub const MAX_CACHED_KEYS: usize = 4;
/// Maximum canonical seal-record payload accepted (small control-plane JSON).
pub const MAX_SEAL_PAYLOAD: usize = 4096;

/// Decoded/expanded verifying key held by `KeyCache` (opaque — fields
/// are crate-private; consumers pass it back to
/// `KeyCache::verify_cached`).
// Expanded PQ keys are inherently multi-KiB; boxing would require heap
// (no_alloc target), so the large-variant layout is deliberate.
#[allow(clippy::large_enum_variant)]
pub enum CachedKey {
    Ed25519(EdVerifyingKey),
    MlDsa44(ml_dsa_44::PublicKey),
    MlDsa65(ml_dsa_65::PublicKey),
    MlDsa87(ml_dsa_87::PublicKey),
    Composite { ml: ml_dsa_65::PublicKey, ed: EdVerifyingKey },
    #[cfg(feature = "slh")]
    Slh128s(slh_dsa::VerifyingKey<slh_dsa::Sha2_128s>),
    #[cfg(feature = "slh")]
    Slh192s(slh_dsa::VerifyingKey<slh_dsa::Sha2_192s>),
    #[cfg(feature = "slh")]
    Slh256s(slh_dsa::VerifyingKey<slh_dsa::Sha2_256s>),
}

struct CacheEntry {
    thumbprint: [u8; 32],
    key: CachedKey,
    tick: u64,
}

/// Observable cache counters for tests and diagnostics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KeyCacheStats {
    pub expansions: u64,
    pub hits: u64,
    pub evictions: u64,
    pub len: usize,
}

/// Bounded per-`keyid` expanded `VerifyingKey` cache (Directive 4).
/// `Option<CacheEntry>` slots keep the struct allocation-free; callers
/// on constrained targets should place the owning `SessionVerifierV2`
/// in static memory or heap outside this crate.
pub struct KeyCache {
    entries: [Option<CacheEntry>; MAX_CACHED_KEYS],
    tick: u64,
    hits: u64,
    expansions: u64,
    evictions: u64,
}

impl Default for KeyCache {
    fn default() -> Self { Self::new() }
}

impl KeyCache {
    pub fn new() -> Self {
        Self {
            entries: core::array::from_fn(|_| None),
            tick: 0,
            hits: 0,
            expansions: 0,
            evictions: 0,
        }
    }

    pub fn stats(&self) -> KeyCacheStats {
        KeyCacheStats {
            expansions: self.expansions,
            hits: self.hits,
            evictions: self.evictions,
            len: self.entries.iter().flatten().count(),
        }
    }

    /// Parse `qorkey:sha256:<64 lowercase hex>` into the 32 B digest.
    pub fn parse_keyid(keyid: &str) -> Result<[u8; 32], VerifyError> {
        let hex = keyid
            .strip_prefix(crate::pq::KEYID_PREFIX)
            .ok_or(VerifyError::BadKeyId)?;
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Err(VerifyError::BadKeyId);
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
                .map_err(|_| VerifyError::BadKeyId)?;
        }
        Ok(out)
    }

    /// Look up `keyid_digest`/`alg`; on a miss, verify the pk bytes
    /// against the `qorkey:sha256:` thumbprint, expand once, insert
    /// (evicting the LRU slot if full), and return the cached key.
    pub fn get_or_expand(
        &mut self,
        alg: AlgorithmId,
        keyid: &str,
        pk: &[u8],
    ) -> Result<&CachedKey, VerifyError> {
        let want = Self::parse_keyid(keyid)?;
        let slot = self
            .entries
            .iter()
            .position(|e| matches!(e, Some(en) if en.thumbprint == want));
        if let Some(i) = slot {
            let en = self.entries[i].as_mut().unwrap();
            self.tick += 1;
            en.tick = self.tick;
            self.hits += 1;
            // alg id is bound inside the thumbprint; a mismatch here would
            // mean a colliding thumbprint — fail closed anyway.
            if !cached_alg_matches(&en.key, alg) {
                return Err(VerifyError::BadKeyId);
            }
            return Ok(&self.entries[i].as_ref().unwrap().key);
        }
        // Thumbprint MUST verify before insertion (zero-trust key pinning).
        let tp = key_thumbprint(alg, pk)?;
        if tp != want {
            return Err(VerifyError::BadKeyId);
        }
        let key = expand_key(alg, pk)?;
        self.expansions += 1;
        let idx = match self.entries.iter().position(|e| e.is_none()) {
            Some(i) => i,
            None => {
                let (lru, _) = self
                    .entries
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (i, e.as_ref().map(|e| e.tick).unwrap_or(0)))
                    .min_by_key(|(_, t)| *t)
                    .unwrap_or((0, 0));
                self.evictions += 1;
                lru
            }
        };
        self.tick += 1;
        self.entries[idx] = Some(CacheEntry { thumbprint: tp, key, tick: self.tick });
        Ok(&self.entries[idx].as_ref().unwrap().key)
    }

    /// Verify `sig` over `msg`/`ctx` with the cached expanded key.
    /// Mirrors `pq::verify` using the same underlying crate primitives
    /// (`verify_strict`, FIPS 204/205 `verify`, `pq::m_prime`); the
    /// strict canonical-A/`is_weak` gate ran once at expansion.
    pub fn verify_cached(
        key: &CachedKey,
        msg: &[u8],
        ctx: &[u8],
        sig: &[u8],
    ) -> Result<(), VerifyError> {
        match key {
            CachedKey::Ed25519(vk) => {
                if !ctx.is_empty() { return Err(VerifyError::SchemaError); }
                let s: [u8; 64] = sig.try_into().map_err(|_| VerifyError::BadSignature)?;
                vk.verify_strict(msg, &EdSignature::from_bytes(&s))
                    .map_err(|_| VerifyError::BadSignature)
            }
            CachedKey::MlDsa44(vk) => {
                if ctx.len() > crate::pq::MAX_CTX { return Err(VerifyError::SchemaError); }
                let s: [u8; 2420] = sig.try_into().map_err(|_| VerifyError::BadSignature)?;
                if !vk.verify(msg, &s, ctx) { return Err(VerifyError::BadSignature); }
                Ok(())
            }
            CachedKey::MlDsa65(vk) => {
                if ctx.len() > crate::pq::MAX_CTX { return Err(VerifyError::SchemaError); }
                let s: [u8; 3309] = sig.try_into().map_err(|_| VerifyError::BadSignature)?;
                if !vk.verify(msg, &s, ctx) { return Err(VerifyError::BadSignature); }
                Ok(())
            }
            CachedKey::MlDsa87(vk) => {
                if ctx.len() > crate::pq::MAX_CTX { return Err(VerifyError::SchemaError); }
                let s: [u8; 4627] = sig.try_into().map_err(|_| VerifyError::BadSignature)?;
                if !vk.verify(msg, &s, ctx) { return Err(VerifyError::BadSignature); }
                Ok(())
            }
            CachedKey::Composite { ml, ed } => {
                if !ctx.is_empty() || sig.len() != 3373 {
                    return Err(VerifyError::SchemaError);
                }
                let (ml_sig, ed_sig) = sig.split_at(3309);
                let mut mp = [0u8; 127];
                let n = m_prime(b"", msg, &mut mp)?;
                let ms: [u8; 3309] = ml_sig.try_into().map_err(|_| VerifyError::BadSignature)?;
                if !ml.verify(&mp[..n], &ms, RFC10073_LABEL) {
                    return Err(VerifyError::BadSignature);
                }
                let es: [u8; 64] = ed_sig.try_into().map_err(|_| VerifyError::BadSignature)?;
                ed.verify_strict(&mp[..n], &EdSignature::from_bytes(&es))
                    .map_err(|_| VerifyError::BadSignature)
            }
            #[cfg(feature = "slh")]
            CachedKey::Slh128s(vk) => slh_verify(vk, msg, ctx, sig),
            #[cfg(feature = "slh")]
            CachedKey::Slh192s(vk) => slh_verify(vk, msg, ctx, sig),
            #[cfg(feature = "slh")]
            CachedKey::Slh256s(vk) => slh_verify(vk, msg, ctx, sig),
        }
    }
}

fn cached_alg_matches(key: &CachedKey, alg: AlgorithmId) -> bool {
    let base = matches!(
        (key, alg),
        (CachedKey::Ed25519(_), AlgorithmId::Ed25519Strict)
            | (CachedKey::MlDsa44(_), AlgorithmId::MlDsa44)
            | (CachedKey::MlDsa65(_), AlgorithmId::MlDsa65)
            | (CachedKey::MlDsa87(_), AlgorithmId::MlDsa87)
            | (CachedKey::Composite { .. }, AlgorithmId::MlDsa65Ed25519Rfc10073)
    );
    #[cfg(feature = "slh")]
    let slh = matches!(
        (key, alg),
        (CachedKey::Slh128s(_), AlgorithmId::SlhDsaSha2_128s)
            | (CachedKey::Slh192s(_), AlgorithmId::SlhDsaSha2_192s)
            | (CachedKey::Slh256s(_), AlgorithmId::SlhDsaSha2_256s)
    );
    #[cfg(not(feature = "slh"))]
    let slh = false;
    base || slh
}

#[cfg(feature = "slh")]
fn slh_verify<P: slh_dsa::ParameterSet>(
    vk: &slh_dsa::VerifyingKey<P>,
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<(), VerifyError> {
    if ctx.len() > crate::pq::MAX_CTX { return Err(VerifyError::SchemaError); }
    let s = slh_dsa::Signature::<P>::try_from(sig).map_err(|_| VerifyError::BadSignature)?;
    vk.try_verify_with_context(msg, ctx, &s).map_err(|_| VerifyError::BadSignature)
}

/// Decode + strict-gate `pk` into its expanded form (runs the same
/// canonical-A / `is_weak` gates as `pq::verify` for Ed25519 halves).
fn expand_key(alg: AlgorithmId, pk: &[u8]) -> Result<CachedKey, VerifyError> {
    alg.require_enabled()?;
    if pk.len() != alg.pk_len() { return Err(VerifyError::BadKeyId); }
    match alg {
        AlgorithmId::Ed25519Strict => Ok(CachedKey::Ed25519(expand_ed(pk)?)),
        AlgorithmId::MlDsa44 => {
            let a: [u8; 1312] = pk.try_into().map_err(|_| VerifyError::BadKeyId)?;
            ml_dsa_44::PublicKey::try_from_bytes(a)
                .map(CachedKey::MlDsa44)
                .map_err(|_| VerifyError::BadKeyId)
        }
        AlgorithmId::MlDsa65 => {
            let a: [u8; 1952] = pk.try_into().map_err(|_| VerifyError::BadKeyId)?;
            ml_dsa_65::PublicKey::try_from_bytes(a)
                .map(CachedKey::MlDsa65)
                .map_err(|_| VerifyError::BadKeyId)
        }
        AlgorithmId::MlDsa87 => {
            let a: [u8; 2592] = pk.try_into().map_err(|_| VerifyError::BadKeyId)?;
            ml_dsa_87::PublicKey::try_from_bytes(a)
                .map(CachedKey::MlDsa87)
                .map_err(|_| VerifyError::BadKeyId)
        }
        AlgorithmId::MlDsa65Ed25519Rfc10073 => {
            let a: [u8; 1952] = pk[..1952].try_into().map_err(|_| VerifyError::BadKeyId)?;
            let ml = ml_dsa_65::PublicKey::try_from_bytes(a)
                .map_err(|_| VerifyError::BadKeyId)?;
            let ed = expand_ed(&pk[1952..])?;
            Ok(CachedKey::Composite { ml, ed })
        }
        #[cfg(feature = "slh")]
        AlgorithmId::SlhDsaSha2_128s => slh_dsa::VerifyingKey::<slh_dsa::Sha2_128s>::try_from(pk)
            .map(CachedKey::Slh128s)
            .map_err(|_| VerifyError::BadKeyId),
        #[cfg(feature = "slh")]
        AlgorithmId::SlhDsaSha2_192s => slh_dsa::VerifyingKey::<slh_dsa::Sha2_192s>::try_from(pk)
            .map(CachedKey::Slh192s)
            .map_err(|_| VerifyError::BadKeyId),
        #[cfg(feature = "slh")]
        AlgorithmId::SlhDsaSha2_256s => slh_dsa::VerifyingKey::<slh_dsa::Sha2_256s>::try_from(pk)
            .map(CachedKey::Slh256s)
            .map_err(|_| VerifyError::BadKeyId),
        #[cfg(not(feature = "slh"))]
        _ => Err(VerifyError::SchemaError),
    }
}

/// Canonical compressed-A recompression + `is_weak` gate (the pk-side
/// half of the ed25519-strict acceptance set; the R/S halves are
/// enforced per-verify by `verify_strict`).
fn expand_ed(pk: &[u8]) -> Result<EdVerifyingKey, VerifyError> {
    let arr: [u8; 32] = pk.try_into().map_err(|_| VerifyError::BadKeyId)?;
    let dec = CompressedEdwardsY(arr).decompress().ok_or(VerifyError::BadKeyId)?;
    if dec.compress().to_bytes() != arr { return Err(VerifyError::BadKeyId); }
    let vk = EdVerifyingKey::from_bytes(&arr).map_err(|_| VerifyError::BadKeyId)?;
    if vk.is_weak() { return Err(VerifyError::BadKeyId); }
    Ok(vk)
}

/// Streaming `qor.session.v2` session verifier.
pub struct SessionVerifierV2 {
    tree: MerkleStack,
    hops: u64,
    sealed_upto: u64,
    seals: u64,
    last_seal_root: Option<[u8; 32]>,
    pub cache: KeyCache,
}

impl Default for SessionVerifierV2 {
    fn default() -> Self { Self::new() }
}

impl SessionVerifierV2 {
    pub fn new() -> Self {
        Self {
            tree: MerkleStack::new(),
            hops: 0,
            sealed_upto: 0,
            seals: 0,
            last_seal_root: None,
            cache: KeyCache::new(),
        }
    }

    pub fn hop_count(&self) -> u64 { self.hops }
    pub fn seal_count(&self) -> u64 { self.seals }
    pub fn merkle_root(&self) -> [u8; 32] { self.tree.root() }
    /// Whether a periodic seal is due at the current hop count
    /// (`closing` is caller-side at session end).
    pub fn seal_due(&self, closing: bool) -> bool { seal_due(self.hops, closing) }

    /// Record one hop's `pae_sha256` leaf digest. Returns `true` when
    /// the hop completes a `SEAL_INTERVAL` boundary and a hybrid PQ
    /// seal is now due.
    pub fn add_hop_digest(&mut self, pae_sha256: &[u8; 32]) -> Result<bool, VerifyError> {
        self.tree.push_leaf(pae_sha256)?;
        self.hops += 1;
        Ok(seal_due(self.hops, false))
    }

    /// Verify a `qor.session.v2` seal record and its hybrid PQ signature.
    ///
    /// `payload` is the canonical seal JSON; `alg`/`keyid`/`pk`/`sig`
    /// come from the DSSE signatures entry (key resolution to pk bytes
    /// is the caller's KEL/manifest job). Enforces: canonical JCS-v2,
    /// `schema == qor.session.v2`, `hop == current hop count`,
    /// `first_hop == sealed_upto`, optional `seal_root`/`prev_seal_root`
    /// commitments matching the live Merkle state, then verifies the
    /// signature over the session PAE via the cached expanded key.
    /// A periodic seal also requires `seal_due(hops)` or `closed == true`.
    pub fn verify_seal_record(
        &mut self,
        payload: &[u8],
        alg: AlgorithmId,
        keyid: &str,
        pk: &[u8],
        sig: &[u8],
    ) -> Result<(), VerifyError> {
        if payload.len() > MAX_SEAL_PAYLOAD { return Err(VerifyError::SchemaError); }
        crate::jcs_v2::validate_v2(payload)?;
        match find_field_v2(payload, "schema")? {
            FieldStatus::Present(v) if v == b"\"qor.session.v2\"" => {}
            _ => return Err(VerifyError::SchemaError),
        }
        let hop = json_u64_field(payload, "hop")?;
        let first_hop = json_u64_field(payload, "first_hop")?;
        let closed = json_bool_field(payload, "closed")?;
        if hop != self.hops || first_hop != self.sealed_upto {
            return Err(VerifyError::SchemaError);
        }
        if !seal_due(hop, closed) { return Err(VerifyError::SchemaError); }
        // Optional commitments, when present, must match live state.
        if let FieldStatus::Present(v) = find_field_v2(payload, "seal_root")? {
            if !hex_field_eq(v, &self.tree.root()) { return Err(VerifyError::PrevHashMismatch); }
        }
        if let FieldStatus::Present(v) = find_field_v2(payload, "prev_seal_root")? {
            let want = self.last_seal_root.unwrap_or([0u8; 32]);
            if !hex_field_eq(v, &want) { return Err(VerifyError::PrevHashMismatch); }
        }
        // Session seal signature covers the session-typed DSSE PAE.
        let mut pae_buf = [0u8; MAX_SEAL_PAYLOAD + 128];
        let n = pae_write(SESSION_PAYLOAD_TYPE, payload, &mut pae_buf)?;
        let key = self.cache.get_or_expand(alg, keyid, pk)?;
        KeyCache::verify_cached(key, &pae_buf[..n], b"", sig)?;
        self.last_seal_root = Some(self.tree.root());
        self.sealed_upto = hop;
        self.seals += 1;
        Ok(())
    }
}

fn json_u64_field(json: &[u8], name: &str) -> Result<u64, VerifyError> {
    match find_field_v2(json, name)? {
        FieldStatus::Present(v) => {
            let s = str::from_utf8(v).map_err(|_| VerifyError::SchemaError)?;
            s.parse::<u64>().map_err(|_| VerifyError::SchemaError)
        }
        _ => Err(VerifyError::SchemaError),
    }
}

fn json_bool_field(json: &[u8], name: &str) -> Result<bool, VerifyError> {
    match find_field_v2(json, name)? {
        FieldStatus::Present(b"true") => Ok(true),
        FieldStatus::Present(b"false") => Ok(false),
        _ => Err(VerifyError::SchemaError),
    }
}

/// `"<64 lowercase hex>"` quoted field equals `want` bytes.
fn hex_field_eq(v: &[u8], want: &[u8; 32]) -> bool {
    if v.len() != 66 || v[0] != b'"' || v[65] != b'"' { return false; }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    (0..32).all(|i| {
        v[1 + 2 * i] == HEX[(want[i] >> 4) as usize] && v[2 + 2 * i] == HEX[(want[i] & 15) as usize]
    })
}
