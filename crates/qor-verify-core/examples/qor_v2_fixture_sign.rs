//! Dev-only deterministic fixture signer for T-0257 golden session/KEL
//! synthesis. This is a `std` host binary — NOT part of the `no_std`
//! verification kernel and never shipped to verifiers.
//!
//! Usage:
//!   qor_v2_fixture_sign <alg> <seed-hex> <msg-hex>
//!
//! `<alg>` is an `AlgorithmId` name (e.g. `mldsa65-ed25519-sha512`) or
//! `0xXXXX` id. `<seed-hex>` is exactly `seed_len` bytes of entropy:
//!   32 B ed25519-strict / ml-dsa-44/65/87 (FIPS 204 `xi` seed),
//!   64 B composite (ml-dsa seed || ed25519 seed),
//!   4n B slh-dsa (sk_seed || sk_prf || pk_seed || opt_rand).
//! Signing is deterministic (`keygen_from_seed` / `try_sign_with_seed` /
//! `slh_keygen_internal` + fixed `opt_rand`), so a (alg, seed, msg) triple
//! always emits the same golden fixture.
//!
//! Output: one JSON line `{"alg","alg_id","pk","keyid","sig"}` with hex
//! fields; `keyid` is the canonical `qorkey:sha256:` thumbprint.

use ed25519_dalek::{Signer as _, SigningKey};
use fips204::traits::{KeyGen, SerDes, Signer};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use qor_verify_core::{keyid_ascii, m_prime, AlgorithmId, RFC10073_LABEL};
use slh_dsa::signature::Keypair;
use slh_dsa::{Sha2_128s, Sha2_192s, Sha2_256s, SigningKey as SlhSigningKey};
use zeroize::ZeroizeOnDrop;

/// Seed buffer (max 4n = 128 B for SLH-DSA-256s); zeroized on drop.
#[derive(ZeroizeOnDrop)]
struct Seed {
    bytes: [u8; 128],
    len: usize,
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("hex: odd length or non-hex digit".into());
    }
    Ok((0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect())
}

fn hex_encode(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for b in b {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

fn seed32(seed: &[u8]) -> Result<[u8; 32], String> {
    seed.try_into().map_err(|_| "seed: expected 32 bytes".to_string())
}

fn sign_mldsa65(ml_seed: &[u8; 32], msg: &[u8], ctx: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(ml_seed);
    let sig = sk
        .try_sign_with_seed(ml_seed, msg, ctx)
        .map_err(|e| format!("ml-dsa-65 sign: {e}"))?;
    Ok((pk.into_bytes().to_vec(), sig.to_vec()))
}

fn sign(alg: AlgorithmId, seed: &[u8], msg: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    match alg {
        AlgorithmId::Ed25519Strict => {
            let sk = SigningKey::from_bytes(&seed32(seed)?);
            Ok((sk.verifying_key().to_bytes().to_vec(), sk.sign(msg).to_bytes().to_vec()))
        }
        AlgorithmId::MlDsa44 => {
            let s = seed32(seed)?;
            let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&s);
            let sig = sk.try_sign_with_seed(&s, msg, b"").map_err(|e| e.to_string())?;
            Ok((pk.into_bytes().to_vec(), sig.to_vec()))
        }
        AlgorithmId::MlDsa65 => sign_mldsa65(&seed32(seed)?, msg, b""),
        AlgorithmId::MlDsa87 => {
            let s = seed32(seed)?;
            let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(&s);
            let sig = sk.try_sign_with_seed(&s, msg, b"").map_err(|e| e.to_string())?;
            Ok((pk.into_bytes().to_vec(), sig.to_vec()))
        }
        AlgorithmId::MlDsa65Ed25519Rfc10073 => {
            let ml_seed = seed32(&seed[..32])?;
            let ed_seed = seed32(&seed[32..64])?;
            let mut mp = [0u8; 127];
            let n = m_prime(b"", msg, &mut mp).map_err(|e| format!("m_prime: {e:?}"))?;
            let (ml_pk, ml_sig) = sign_mldsa65(&ml_seed, &mp[..n], RFC10073_LABEL)?;
            let ed_sk = SigningKey::from_bytes(&ed_seed);
            let ed_sig = ed_sk.sign(&mp[..n]).to_bytes();
            let ed_pk = ed_sk.verifying_key().to_bytes();
            let mut pk = ml_pk;
            pk.extend_from_slice(&ed_pk);
            let mut sig = ml_sig;
            sig.extend_from_slice(&ed_sig);
            Ok((pk, sig))
        }
        AlgorithmId::SlhDsaSha2_128s => sign_slh::<Sha2_128s>(seed, msg),
        AlgorithmId::SlhDsaSha2_192s => sign_slh::<Sha2_192s>(seed, msg),
        AlgorithmId::SlhDsaSha2_256s => sign_slh::<Sha2_256s>(seed, msg),
    }
}

fn sign_slh<P>(seed: &[u8], msg: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String>
where
    P: slh_dsa::ParameterSet,
{
    let n = seed.len() / 4;
    let sk = SlhSigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..2 * n], &seed[2 * n..3 * n]);
    let sig = sk
        .try_sign_with_context(msg, b"", Some(&seed[3 * n..]))
        .map_err(|e| e.to_string())?;
    Ok((sk.verifying_key().to_bytes().to_vec(), sig.to_bytes().to_vec()))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: {} <alg-name|0xXXXX> <seed-hex> <msg-hex>", args[0]);
        std::process::exit(2);
    }
    let alg = match AlgorithmId::from_name(&args[1]).or_else(|| {
        u16::from_str_radix(args[1].trim_start_matches("0x"), 16)
            .ok()
            .and_then(AlgorithmId::from_u16)
    }) {
        Some(a) => a,
        None => {
            eprintln!("unknown algorithm: {}", args[1]);
            std::process::exit(2);
        }
    };
    let raw_seed = hex_decode(&args[2]).unwrap_or_else(|e| {
        eprintln!("seed: {e}");
        std::process::exit(2);
    });
    let msg = hex_decode(&args[3]).unwrap_or_else(|e| {
        eprintln!("msg: {e}");
        std::process::exit(2);
    });
    if raw_seed.len() != alg.seed_len() {
        eprintln!("seed: {} requires {} bytes, got {}", alg.name(), alg.seed_len(), raw_seed.len());
        std::process::exit(2);
    }
    let mut s = Seed { bytes: [0u8; 128], len: raw_seed.len() };
    s.bytes[..s.len].copy_from_slice(&raw_seed);
    match sign(alg, &s.bytes[..s.len], &msg) {
        Ok((pk, sig)) => {
            let mut kid = [0u8; 78];
            let n = keyid_ascii(alg, &pk, &mut kid).expect("keyid buffer");
            println!(
                "{{\"alg\":\"{}\",\"alg_id\":\"0x{:04x}\",\"pk\":\"{}\",\"keyid\":\"{}\",\"sig\":\"{}\"}}",
                alg.name(),
                alg.id(),
                hex_encode(&pk),
                core::str::from_utf8(&kid[..n]).unwrap(),
                hex_encode(&sig)
            );
        }
        Err(e) => {
            eprintln!("sign failed: {e}");
            std::process::exit(1);
        }
    }
    // s zeroized on drop.
}
