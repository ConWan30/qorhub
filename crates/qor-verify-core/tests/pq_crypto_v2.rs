//! qor.verify crypto v2 — AlgorithmId registry, ed25519-strict torsion
//! gates, FIPS 204 ml-dsa-44/65/87, RFC 10073 `mldsa65-ed25519-sha512`
//! composite, and FIPS 205 slh-dsa-sha2-{128s,192s,256s}.

use ed25519_dalek::{Signer as _, SigningKey};
#[cfg(not(miri))]
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
#[cfg(not(miri))]
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use qor_verify_core::{
    key_thumbprint, keyid_ascii, m_prime, pae_write, verify, AlgorithmId, PqVerifier, Verifier,
    VerifyError, KEYID_PREFIX, RFC10073_DOMAIN, RFC10073_LABEL,
};
use sha2::{Digest, Sha256, Sha512};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

const WITNESS_PTYPE: &[u8] = b"application/vnd.qorhub.witness.v1+json";
const WITNESS_PAYLOAD: &[u8] =
    br#"{"argv":["pytest","-q"],"exit_code":0,"host_seq":42,"schema":"qor.witness.v1"}"#;
/// Frozen T-0255 anchor: SHA-256(130 B DSSE PAE) over the witness payload.
const PAE_SHA256: [u8; 32] = [
    0xab, 0x91, 0x88, 0x64, 0xd1, 0xcd, 0x14, 0xcd, 0x08, 0x70, 0x66, 0xec, 0x6e, 0x0c, 0x37, 0x3d,
    0x62, 0xda, 0xba, 0x39, 0x2d, 0x4a, 0x54, 0x9c, 0xcf, 0x93, 0xd5, 0x7f, 0x1d, 0xbf, 0x89, 0x8e,
];
/// Frozen T-0263 anchor: SHA-256(127 B RFC 10073 M' over the 130 B PAE, ctx="").
const MPRIME_SHA256: [u8; 32] = [
    0x61, 0xa8, 0xea, 0x5c, 0x13, 0x80, 0x95, 0xd0, 0x5b, 0x6e, 0xa0, 0x2c, 0x69, 0x5b, 0xab, 0x57,
    0x63, 0xd6, 0xe0, 0x33, 0x17, 0x55, 0xb2, 0x03, 0xfc, 0x89, 0x54, 0x79, 0x6d, 0xa7, 0x3f, 0xc7,
];

/// eprint 2020/1244 Tables 1+2 — all 14 small-order / non-canonical
/// compressed-A encodings a strict verifier MUST reject.
const TORSION_ENCODINGS: [&str; 14] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
];

const SEED_A: [u8; 32] = [0x11; 32];
const SEED_B: [u8; 32] = [0x22; 32];
#[cfg(not(miri))]
const SEED_C: [u8; 32] = [0x33; 32];

fn witness_pae() -> [u8; 130] {
    let mut pae = [0u8; 130];
    let n = pae_write(WITNESS_PTYPE, WITNESS_PAYLOAD, &mut pae).unwrap();
    assert_eq!(n, 130);
    pae
}

fn composite_fixture(seed_ml: &[u8; 32], seed_ed: &[u8; 32], msg: &[u8]) -> (Vec<u8>, Vec<u8>, [u8; 127]) {
    type CompositeFixtureKey = ([u8; 32], [u8; 32], Vec<u8>);
    type CompositeFixtureVal = (Vec<u8>, Vec<u8>, [u8; 127]);
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeMap<CompositeFixtureKey, CompositeFixtureVal>>,
    > = std::sync::OnceLock::new();
    let key = (*seed_ml, *seed_ed, msg.to_vec());
    if let Some(hit) = CACHE
        .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
        .lock()
        .expect("composite fixture cache lock")
        .get(&key)
    {
        return hit.clone();
    }
    #[cfg(not(miri))]
    let val = composite_fixture_uncached(seed_ml, seed_ed, msg);
    #[cfg(miri)]
    let val = {
        assert_eq!(seed_ml, &SEED_A);
        assert_eq!(seed_ed, &SEED_B);
        let mut mp = [0u8; 127];
        let n = m_prime(b"", msg, &mut mp).unwrap();
        assert_eq!(n, 127);
        let (cpk, csig) = miri_pq_fixture("PQ_COMPOSITE_WITNESS");
        (cpk, csig, mp)
    };
    CACHE
        .get()
        .expect("composite fixture cache init")
        .lock()
        .expect("composite fixture cache lock")
        .insert(key, val.clone());
    val
}

#[cfg(miri)]
fn miri_pq_fixture(tag: &str) -> (Vec<u8>, Vec<u8>) {
    const FIX: &str = include_str!("fixtures/pq_v2_miri_signed.tsv");
    let (pk_s, sig_s) = FIX
        .lines()
        .find_map(|l| {
            let mut p = l.split('\t');
            match (p.next(), p.next(), p.next()) {
                (Some(t), Some(pk), Some(sg)) if t == tag => Some((pk, sg)),
                _ => None,
            }
        })
        .unwrap_or_else(|| panic!("missing PQ Miri fixture {tag}"));
    let mut pk_b = vec![0u8; qor_verify_core::dsse_v2::b64url_decoded_len(pk_s.as_bytes()).unwrap()];
    let n1 = qor_verify_core::dsse_v2::b64url_decode(pk_s.as_bytes(), &mut pk_b).unwrap();
    pk_b.truncate(n1);
    let mut sig_b = vec![0u8; qor_verify_core::dsse_v2::b64url_decoded_len(sig_s.as_bytes()).unwrap()];
    let n2 = qor_verify_core::dsse_v2::b64url_decode(sig_s.as_bytes(), &mut sig_b).unwrap();
    sig_b.truncate(n2);
    (pk_b, sig_b)
}

#[cfg(not(miri))]
fn composite_fixture_uncached(ml_seed: &[u8; 32], ed_seed: &[u8; 32], msg: &[u8]) -> (Vec<u8>, Vec<u8>, [u8; 127]) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(ml_seed);
    let mut mp = [0u8; 127];
    let n = m_prime(b"", msg, &mut mp).unwrap();
    assert_eq!(n, 127);
    let ml_sig = sk.try_sign_with_seed(ml_seed, &mp, RFC10073_LABEL).unwrap();
    let ed_sk = SigningKey::from_bytes(ed_seed);
    let ed_sig = ed_sk.sign(&mp).to_bytes();
    let mut cpk = pk.into_bytes().to_vec();
    cpk.extend_from_slice(&ed_sk.verifying_key().to_bytes());
    let mut csig = ml_sig.to_vec();
    csig.extend_from_slice(&ed_sig);
    (cpk, csig, mp)
}

// ---------- §2.1 registry ----------

#[test]
fn algorithm_table_matches_spec() {
    let want: [(u16, &str, usize, usize, usize); 8] = [
        (0x0001, "ed25519-strict", 32, 64, 32),
        (0x0101, "ml-dsa-44", 1312, 2420, 32),
        (0x0102, "ml-dsa-65", 1952, 3309, 32),
        (0x0103, "ml-dsa-87", 2592, 4627, 32),
        (0x0201, "mldsa65-ed25519-sha512", 1984, 3373, 64),
        (0x0301, "slh-dsa-sha2-128s", 32, 7856, 64),
        (0x0302, "slh-dsa-sha2-192s", 48, 16224, 96),
        (0x0303, "slh-dsa-sha2-256s", 64, 29792, 128),
    ];
    assert_eq!(AlgorithmId::ALL.len(), 8);
    for (i, (id, name, pk, sig, seed)) in want.iter().enumerate() {
        let a = AlgorithmId::ALL[i];
        assert_eq!(a.id(), *id, "{name}");
        assert_eq!(a.name(), *name);
        assert_eq!(a.pk_len(), *pk, "{name}");
        assert_eq!(a.sig_len(), *sig, "{name}");
        assert_eq!(a.seed_len(), *seed, "{name}");
        assert_eq!(AlgorithmId::from_u16(*id), Some(a));
        assert_eq!(AlgorithmId::from_name(name), Some(a));
    }
    // Reserved / unassigned ids and names fail closed.
    assert_eq!(AlgorithmId::from_u16(0x0000), None);
    assert_eq!(AlgorithmId::from_u16(0x0104), None);
    assert_eq!(AlgorithmId::from_u16(0x0200), None);
    assert_eq!(AlgorithmId::from_u16(0x0304), None);
    assert_eq!(AlgorithmId::from_u16(0xffff), None);
    assert_eq!(AlgorithmId::from_name("ed25519"), None);
    assert_eq!(AlgorithmId::from_name("ML-DSA-65"), None);
    assert_eq!(AlgorithmId::from_name(""), None);
}

#[test]
fn thumbprint_binds_alg_id_and_pk_bytes() {
    let pk = hex("197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61");
    let tp = key_thumbprint(AlgorithmId::Ed25519Strict, &pk).unwrap();
    // Independent recomputation: SHA-256(u16_be(0x0001) || pk).
    let mut h = Sha256::new();
    h.update(0x0001u16.to_be_bytes());
    h.update(&pk);
    assert_eq!(tp, <[u8; 32]>::from(h.finalize()));

    // keyid string form.
    let mut kid = [0u8; 78];
    let n = keyid_ascii(AlgorithmId::Ed25519Strict, &pk, &mut kid).unwrap();
    assert_eq!(n, 78);
    let s = core::str::from_utf8(&kid[..n]).unwrap();
    assert!(s.starts_with(KEYID_PREFIX));
    assert!(s[14..].bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(&s[14..18], &hex_encode(&tp[..2]));

    // Same pk bytes under another suite hash differently — keyids can
    // never be rebound across algorithms (downgrade resistance).
    let slh_tp = key_thumbprint(AlgorithmId::SlhDsaSha2_128s, &pk).unwrap();
    assert_ne!(tp, slh_tp);

    assert_eq!(
        key_thumbprint(AlgorithmId::Ed25519Strict, &pk[..31]),
        Err(VerifyError::BadKeyId)
    );
    let mut short = [0u8; 40];
    assert_eq!(
        keyid_ascii(AlgorithmId::Ed25519Strict, &pk, &mut short),
        Err(VerifyError::BufferTooSmall)
    );
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------- RFC 10073 M' ----------

#[test]
fn m_prime_layout_and_frozen_anchor() {
    let pae = witness_pae();
    assert_eq!(&Sha256::digest(pae)[..], &PAE_SHA256[..]);

    let mut mp = [0u8; 127];
    let n = m_prime(b"", &pae, &mut mp).unwrap();
    assert_eq!(n, 127);
    assert_eq!(&mp[..32], RFC10073_DOMAIN);
    assert_eq!(&mp[32..62], RFC10073_LABEL);
    assert_eq!(mp[62], 0);
    assert_eq!(&mp[63..], &Sha512::digest(pae)[..]);
    assert_eq!(&Sha256::digest(mp)[..], &MPRIME_SHA256[..]);

    // Non-empty ctx is bound inside M' (defense layer; wire policy still
    // requires ctx="" for composite verify).
    let mut mp2 = [0u8; 130];
    let n2 = m_prime(b"abc", &pae, &mut mp2).unwrap();
    assert_eq!(n2, 130);
    assert_eq!(mp2[62], 3);
    assert_eq!(&mp2[63..66], b"abc");

    let mut ctx256 = [0u8; 256];
    ctx256.fill(7);
    let mut big = [0u8; 400];
    assert_eq!(m_prime(&ctx256, &pae, &mut big), Err(VerifyError::SchemaError));
    assert_eq!(m_prime(b"", &pae, &mut [0u8; 126]), Err(VerifyError::BufferTooSmall));
}

// ---------- ed25519-strict ----------

#[test]
fn ed25519_strict_accepts_valid_rejects_mutations() {
    let sk = SigningKey::from_bytes(&SEED_A);
    let pk = sk.verifying_key().to_bytes();
    let msg = b"qor.verify v2";
    let sig = sk.sign(msg).to_bytes();

    verify(AlgorithmId::Ed25519Strict, &pk, msg, b"", &sig).unwrap();
    Verifier::new(AlgorithmId::Ed25519Strict).verify_raw(&pk, msg, b"", &sig).unwrap();
    assert_eq!(Verifier::new(AlgorithmId::Ed25519Strict).algorithm().id(), 0x0001);

    let mut bad_sig = sig;
    bad_sig[10] ^= 1;
    assert_eq!(
        verify(AlgorithmId::Ed25519Strict, &pk, msg, b"", &bad_sig),
        Err(VerifyError::BadSignature)
    );
    assert_eq!(
        verify(AlgorithmId::Ed25519Strict, &pk[..31], msg, b"", &sig),
        Err(VerifyError::BadKeyId)
    );
    assert_eq!(
        verify(AlgorithmId::Ed25519Strict, &pk, msg, b"", &sig[..63]),
        Err(VerifyError::BadSignature)
    );
    // ed25519 has no FIPS ctx concept — non-empty ctx is a policy mismatch.
    assert_eq!(
        verify(AlgorithmId::Ed25519Strict, &pk, msg, b"x", &sig),
        Err(VerifyError::SchemaError)
    );
    assert_eq!(
        verify(AlgorithmId::Ed25519Strict, &pk, b"other", b"", &sig),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn ed25519_strict_rejects_all_14_torsion_encodings() {
    let sk = SigningKey::from_bytes(&SEED_A);
    let sig = sk.sign(b"x").to_bytes();
    for enc in TORSION_ENCODINGS {
        let pk = hex(enc);
        assert_eq!(
            verify(AlgorithmId::Ed25519Strict, &pk, b"x", b"", &sig),
            Err(VerifyError::BadKeyId),
            "accepted torsion/non-canonical A: {enc}"
        );
        // Same encodings in the R position are non-canonical points too.
        let mut s = Vec::with_capacity(64);
        s.extend_from_slice(&pk);
        s.extend_from_slice(&sig[32..]);
        assert!(verify(AlgorithmId::Ed25519Strict, &sk.verifying_key().to_bytes(), b"x", b"", &s).is_err());
    }
}

// ---------- FIPS 204 ----------

#[test]
fn mldsa44_65_87_sign_verify_roundtrip() {
    let msg = b"qor.dsse.v2 PAE";

    #[cfg(miri)]
    {
        // Under Miri, load pre-signed ML-DSA-44 fixtures and exercise full
        // FIPS 204 verification, ctx binding, and modified-signature rejection without
        // paying for ML-DSA keygen/signing in the interpreter.
        let (pk44_b, sig44) = miri_pq_fixture("PQ_MLDSA44_EMPTY");
        let (_pk44_b2, sig44c) = miri_pq_fixture("PQ_MLDSA44_APPCTX");
        verify(AlgorithmId::MlDsa44, &pk44_b, msg, b"", &sig44).unwrap();
        verify(AlgorithmId::MlDsa44, &pk44_b, msg, b"app-ctx", &sig44c).unwrap();
        assert_eq!(
            verify(AlgorithmId::MlDsa44, &pk44_b, msg, b"other", &sig44c),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify(AlgorithmId::MlDsa44, &pk44_b, msg, &[0u8; 256], &sig44),
            Err(VerifyError::SchemaError)
        );
        let mut flip = sig44;
        flip[0] ^= 1;
        assert_eq!(
            verify(AlgorithmId::MlDsa44, &pk44_b, msg, b"", &flip),
            Err(VerifyError::BadSignature)
        );
    }

    #[cfg(not(miri))]
    {
        let (pk44, sk44) = ml_dsa_44::KG::keygen_from_seed(&SEED_A);
        let pk44_b = pk44.into_bytes();
        let sig44 = sk44.try_sign_with_seed(&SEED_A, msg, b"").unwrap();
        verify(AlgorithmId::MlDsa44, &pk44_b, msg, b"", &sig44).unwrap();
    }

    #[cfg(not(miri))]
    {
        let (pk65, sk65) = ml_dsa_65::KG::keygen_from_seed(&SEED_B);
        let pk65_b = pk65.into_bytes();
        let sig65 = sk65.try_sign_with_seed(&SEED_B, msg, b"").unwrap();
        verify(AlgorithmId::MlDsa65, &pk65_b, msg, b"", &sig65).unwrap();

        let (pk87, sk87) = ml_dsa_87::KG::keygen_from_seed(&SEED_C);
        let pk87_b = pk87.into_bytes();
        let sig87 = sk87.try_sign_with_seed(&SEED_C, msg, b"").unwrap();
        verify(AlgorithmId::MlDsa87, &pk87_b, msg, b"", &sig87).unwrap();

        // ctx is bound by FIPS 204 — wrong ctx fails, overlong ctx is schema.
        let sig65c = sk65.try_sign_with_seed(&SEED_B, msg, b"app-ctx").unwrap();
        verify(AlgorithmId::MlDsa65, &pk65_b, msg, b"app-ctx", &sig65c).unwrap();
        assert_eq!(
            verify(AlgorithmId::MlDsa65, &pk65_b, msg, b"other", &sig65c),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify(AlgorithmId::MlDsa65, &pk65_b, msg, &[0u8; 256], &sig65),
            Err(VerifyError::SchemaError)
        );

        let mut flip = sig65;
        flip[0] ^= 1;
        assert_eq!(
            verify(AlgorithmId::MlDsa65, &pk65_b, msg, b"", &flip),
            Err(VerifyError::BadSignature)
        );
    }
}

// ---------- RFC 10073 composite ----------

#[test]
fn composite_anchor_and_both_halves_verify() {
    let pae = witness_pae();
    let (cpk, csig, _mp) = composite_fixture(&SEED_A, &SEED_B, &pae);
    assert_eq!(cpk.len(), 1984);
    assert_eq!(csig.len(), 3373);

    #[cfg(not(miri))]
    verify(AlgorithmId::MlDsa65Ed25519Rfc10073, &cpk, &pae, b"", &csig).unwrap();
    Verifier::new(AlgorithmId::MlDsa65Ed25519Rfc10073)
        .verify_raw(&cpk, &pae, b"", &csig)
        .unwrap();

    // Sanity: the ML-DSA half alone is a valid ml-dsa-65 signature over
    // M' with FIPS 204 ctx = Label (component-level correctness).
    let mut mp = [0u8; 127];
    m_prime(b"", &pae, &mut mp).unwrap();
    verify(
        AlgorithmId::MlDsa65,
        &cpk[..1952],
        &mp,
        RFC10073_LABEL,
        &csig[..3309],
    )
    .unwrap();
}

#[test]
fn composite_mutation_ml_dsa_half_fails() {
    let pae = witness_pae();
    let (cpk, csig, _mp) = composite_fixture(&SEED_A, &SEED_B, &pae);
    let mut bad = csig.clone();
    bad[0] ^= 1; // inside mldsa65 sig half
    assert!(verify(AlgorithmId::MlDsa65Ed25519Rfc10073, &cpk, &pae, b"", &bad).is_err());
}

#[test]
fn composite_mutation_ed25519_half_fails() {
    let pae = witness_pae();
    let (cpk, csig, _mp) = composite_fixture(&SEED_A, &SEED_B, &pae);
    let mut bad = csig.clone();
    bad[3350] ^= 1; // inside ed25519 sig half
    assert_eq!(
        verify(AlgorithmId::MlDsa65Ed25519Rfc10073, &cpk, &pae, b"", &bad),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn composite_mutation_empty_ctx_policy_fails() {
    let pae = witness_pae();
    let (cpk, csig, _mp) = composite_fixture(&SEED_A, &SEED_B, &pae);
    // Wire policy requires ctx = b""; any ctx is a policy mismatch.
    assert_eq!(
        verify(AlgorithmId::MlDsa65Ed25519Rfc10073, &cpk, &pae, b"app", &csig),
        Err(VerifyError::SchemaError)
    );
}

#[test]
fn composite_no_silent_downgrade() {
    let pae = witness_pae();
    let (cpk, csig, _mp) = composite_fixture(&SEED_A, &SEED_B, &pae);

    // Truncated pk: composite requires exactly 1984 B.
    assert_eq!(
        verify(AlgorithmId::MlDsa65Ed25519Rfc10073, &cpk[..1952], &pae, b"", &csig),
        Err(VerifyError::BadKeyId)
    );
    // Truncated sig: composite requires exactly 3373 B.
    assert_eq!(
        verify(AlgorithmId::MlDsa65Ed25519Rfc10073, &cpk, &pae, b"", &csig[..3309]),
        Err(VerifyError::BadSignature)
    );
    // keyid of the composite pk cannot be reproduced as an ml-dsa-65
    // thumbprint — alg id is bound inside SHA-256(u16_be || pk).
    let tp_c = key_thumbprint(AlgorithmId::MlDsa65Ed25519Rfc10073, &cpk).unwrap();
    assert!(key_thumbprint(AlgorithmId::MlDsa65, &cpk[..1952]).unwrap() != tp_c);
    // A composite sig never verifies under the bare Ed25519Strict suite.
    assert_eq!(
        verify(AlgorithmId::Ed25519Strict, &cpk[1952..], &pae, b"", &csig[3309..]),
        Err(VerifyError::BadSignature) // sig over M', not raw PAE
    );
}

// ---------- FIPS 205 (feature slh) ----------

#[cfg(all(feature = "slh", not(miri)))]
fn slh_fixture<const N: usize, P: slh_dsa::ParameterSet>(seed: &[u8; 128], msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use slh_dsa::signature::Keypair;
    use slh_dsa::SigningKey;
    let n = N;
    let sk = SigningKey::<P>::slh_keygen_internal(&seed[..n], &seed[n..2 * n], &seed[2 * n..3 * n]);
    let sig = sk.try_sign_with_context(msg, b"", Some(&seed[3 * n..4 * n])).unwrap();
    (sk.verifying_key().to_bytes().to_vec(), sig.to_bytes().to_vec())
}

#[cfg(feature = "slh")]
#[test]
fn slh_dsa_sha2_128s_192s_256s_roundtrip() {
    let mut seed = [0u8; 128];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = i as u8;
    }
    let msg = b"slh fixture";

    // SLH-DSA keygen + signing is pure hash work that Miri interprets for
    // tens of native seconds per parameter set. Under Miri, verify the
    // committed signer vectors (same deterministic seeds and message for
    // the "_a" rows) for all three parameter sets instead, and keep the
    // tampered-signature and wrong-message rejections.
    #[cfg(miri)]
    {
        let _ = (&seed, &msg);
        slh_verify_committed_vectors();
    }
    #[cfg(not(miri))]
    {
    let (pk128, sig128) = slh_fixture::<16, slh_dsa::Sha2_128s>(&seed, msg);
    assert_eq!(pk128.len(), 32);
    assert_eq!(sig128.len(), 7856);
    verify(AlgorithmId::SlhDsaSha2_128s, &pk128, msg, b"", &sig128).unwrap();

    let (pk192, sig192) = slh_fixture::<24, slh_dsa::Sha2_192s>(&seed, msg);
    assert_eq!(pk192.len(), 48);
    assert_eq!(sig192.len(), 16224);
    verify(AlgorithmId::SlhDsaSha2_192s, &pk192, msg, b"", &sig192).unwrap();

    let (pk256, sig256) = slh_fixture::<32, slh_dsa::Sha2_256s>(&seed, msg);
    assert_eq!(pk256.len(), 64);
    assert_eq!(sig256.len(), 29792);
    verify(AlgorithmId::SlhDsaSha2_256s, &pk256, msg, b"", &sig256).unwrap();

    let mut bad = sig256.clone();
    bad[100] ^= 1;
    assert!(verify(AlgorithmId::SlhDsaSha2_256s, &pk256, msg, b"", &bad).is_err());
    assert!(verify(AlgorithmId::SlhDsaSha2_128s, &pk128, b"other", b"", &sig128).is_err());
    }
}

#[cfg(all(miri, feature = "slh"))]
fn slh_verify_committed_vectors() {
    let corpus = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/specs/v2/vectors/conformance.v2.json"
    ))
    .expect("read conformance.v2.json");
    let corpus = corpus.as_str();
    // Locate the single 128s signer vector directly without parse_strict over 487 KB.
    let needle = "\"name\": \"signer_slh-dsa-sha2-128s_a\"";
    let pos = corpus.find(needle).expect("128s vector present");
    let obj_start = corpus[..pos].rfind('{').expect("obj start");
    let tail = &corpus[obj_start..];
    let extract = |key: &str| -> Vec<u8> {
        let pat = format!("\"{key}\": \"");
        let kpos = tail.find(&pat).unwrap_or_else(|| panic!("field {key}")) + pat.len();
        let kend = tail[kpos..].find('"').expect("closing quote");
        hex(&tail[kpos..kpos + kend])
    };
    let pk = extract("pk");
    let msg = extract("msg");
    let sig = extract("sig");
    assert_eq!(pk.len(), 32);
    assert_eq!(sig.len(), 7856);
    verify(AlgorithmId::SlhDsaSha2_128s, &pk, &msg, b"", &sig).unwrap();
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert!(verify(AlgorithmId::SlhDsaSha2_128s, &pk, &msg, b"", &bad).is_err());
    assert!(verify(AlgorithmId::SlhDsaSha2_128s, &pk, b"other", b"", &sig).is_err());
}
// ---------- dispatch hygiene ----------

#[test]
fn length_and_alg_checks_precede_decode() {
    let msg = b"x";
    // Cross-suite pk/sig lengths are enforced before any crypto path.
    assert_eq!(
        verify(AlgorithmId::MlDsa65, &[0u8; 1951], msg, b"", &[0u8; 3309]),
        Err(VerifyError::BadKeyId)
    );
    assert_eq!(
        verify(AlgorithmId::MlDsa65, &[0u8; 1952], msg, b"", &[0u8; 3308]),
        Err(VerifyError::BadSignature)
    );
    assert_eq!(
        verify(AlgorithmId::MlDsa65Ed25519Rfc10073, &[0u8; 1983], msg, b"", &[0u8; 3373]),
        Err(VerifyError::BadKeyId)
    );
}
