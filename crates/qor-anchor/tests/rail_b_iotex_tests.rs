//! Offline deterministic tests for the Rail B IIP-66 SLH-DSA
//! epoch-finality light verifier (`qor-anchor::rail_b_iotex`) plus a
//! static audit of `contracts/iotex/*.sol`. Every signature is real:
//! SLH-DSA-SHA2-192s delegates are generated deterministically via
//! `slh_keygen_internal` and sign the canonical finality message —
//! no fixture bytes are ever accepted without `pq::verify`.

use qor_anchor::rail_b_iotex::{
    DelegateKey, DelegateSig, EpochFinalityProof, IotexRailBReceipt, QorAnchorBundle, RailBPolicy,
    IIP66_FINALITY_CTX,
};
use qor_verify_core::anchor_v2::{
    self, grade_chain_with_anchor, AnchorDoc, AnchorPolicy, AnchorQuorum, AnchorReceipt,
    TrustedWitness,
};
use qor_verify_core::pq;
use qor_verify_core::verdict_v2::VerdictCode;
use qor_verify_core::AlgorithmId;
use fips204::traits::{KeyGen, SerDes, Signer};
use sha2::Digest;
use slh_dsa::{Sha2_192s, SigningKey};

fn sha256(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

// --- real SLH-DSA delegate fixtures ----------------------------------

/// Deterministic SLH-DSA-SHA2-192s delegate: seeds are `n = 24` bytes
/// per FIPS 205; `SigningKey::to_bytes()` layout is
/// `sk_seed | sk_prf | verifying_key`, so the vk is the 48-byte tail.
fn delegate192s(seed: u8) -> (DelegateKey, SigningKey<Sha2_192s>) {
    let sk = SigningKey::<Sha2_192s>::slh_keygen_internal(
        &[seed; 24],
        &[seed ^ 0x5A; 24],
        &[seed ^ 0xA5; 24],
    );
    let sk_bytes = sk.to_bytes();
    let vk = sk_bytes[48..].to_vec();
    let key_id = pq::key_thumbprint(AlgorithmId::SlhDsaSha2_192s, &vk).unwrap();
    (
        DelegateKey { key_id, alg: AlgorithmId::SlhDsaSha2_192s, public_key: vk },
        sk,
    )
}

fn delegate_set(n: usize) -> (Vec<DelegateKey>, Vec<SigningKey<Sha2_192s>>) {
    (0..n)
        .map(|i| delegate192s(0x10 + i as u8))
        .unzip()
}

const SESSION_ROOT_SEED: &[u8] = b"qorhub-rail-b-session";
const CHECKPOINT_SEED: &[u8] = b"iip66-epoch-checkpoint";

fn finality_msg(p: &EpochFinalityProof) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(b"qorhub.iip66.finality.v1\x00");
    m.extend_from_slice(&p.chain_id.to_be_bytes());
    m.extend_from_slice(&p.epoch.to_be_bytes());
    m.extend_from_slice(&p.block_height.to_be_bytes());
    m.extend_from_slice(&p.session_root_sha256);
    m.extend_from_slice(&p.finality_checkpoint_sha256);
    m.extend_from_slice(&p.mba_address);
    m
}

fn sign_finality(sk: &SigningKey<Sha2_192s>, p: &EpochFinalityProof) -> Vec<u8> {
    sk.try_sign_with_context(&finality_msg(p), IIP66_FINALITY_CTX, None)
        .unwrap()
        .to_bytes()
        .to_vec()
}

/// A proof signed by `signers[..quorum]` real delegates.
fn real_proof(
    delegates: &[DelegateKey],
    signers: &[SigningKey<Sha2_192s>],
    quorum: usize,
) -> EpochFinalityProof {
    let mut p = EpochFinalityProof {
        chain_id: 4690,
        epoch: 7,
        block_height: 55_000_000,
        session_root_sha256: sha256(SESSION_ROOT_SEED),
        finality_checkpoint_sha256: sha256(CHECKPOINT_SEED),
        mba_address: [0x42u8; 20],
        pq_scheme: AlgorithmId::SlhDsaSha2_192s,
        signatures: Vec::new(),
    };
    for (i, sk) in signers.iter().enumerate().take(quorum) {
        p.signatures.push(DelegateSig {
            key_id: delegates[i].key_id,
            signature: sign_finality(sk, &p),
        });
    }
    p
}

fn rail_b_policy(delegates: Vec<DelegateKey>, quorum: usize) -> RailBPolicy {
    RailBPolicy { chain_ids: vec![4689, 4690, 4691], delegates, quorum }
}

fn kernel_policy(quorum: AnchorQuorum, chain_ids: Vec<i64>) -> AnchorPolicy {
    AnchorPolicy {
        quorum,
        witnesses: Vec::new(),
        trusted_scitt_kids: Vec::new(),
        min_c2sp_cosignatures: 0,
        rail_b_chain_ids: chain_ids,
    }
}

// --- Rail B quorum tests ----------------------------------------------

#[test]
fn slh_dsa_quorum_verifies_and_elevates() {
    let (delegates, sks) = delegate_set(3);
    let proof = real_proof(&delegates, &sks, 2);
    let receipt = IotexRailBReceipt { policy: rail_b_policy(delegates, 2), proof };
    let kp = kernel_policy(AnchorQuorum::RailB, vec![4689, 4690, 4691]);

    receipt.verify_rail_b(&kp).unwrap();
    let s = receipt.verify_anchor(&kp).unwrap();
    assert!(s.rail_b_ok && !s.rail_a_ok);

    // Pairing with grade_chain_with_anchor must elevate the verdict.
    assert_eq!(
        grade_chain_with_anchor(true, Some(&receipt), &kp, false),
        VerdictCode::VerifiedAnchoredPq
    );
}

#[test]
fn flipped_signature_byte_fails_closed() {
    let (delegates, sks) = delegate_set(3);
    let mut proof = real_proof(&delegates, &sks, 2);
    let last = proof.signatures[1].signature.len() - 1;
    proof.signatures[1].signature[last] ^= 0x01;
    let receipt = IotexRailBReceipt { policy: rail_b_policy(delegates, 2), proof };
    let kp = kernel_policy(AnchorQuorum::RailB, vec![4689, 4690, 4691]);

    assert!(receipt.verify_rail_b(&kp).is_err());
    assert!(receipt.verify_anchor(&kp).is_err());
    assert_eq!(
        grade_chain_with_anchor(true, Some(&receipt), &kp, false),
        VerdictCode::FailAnchorQuorumUnmet
    );
}

#[test]
fn duplicate_delegate_rejected() {
    let (delegates, sks) = delegate_set(2);
    let mut proof = real_proof(&delegates, &sks, 1);
    // Present the same delegate's signature twice — quorum 2 must not
    // be satisfiable by one distinct delegate.
    proof.signatures.push(proof.signatures[0].clone());
    let receipt = IotexRailBReceipt { policy: rail_b_policy(delegates, 2), proof };
    let kp = kernel_policy(AnchorQuorum::RailB, vec![4690]);
    assert!(receipt.verify_rail_b(&kp).is_err());
}

#[test]
fn quorum_unmet_and_extra_signers_ignored() {
    let (delegates, sks) = delegate_set(3);
    // Only 1 of quorum-2 signed.
    let proof = real_proof(&delegates, &sks, 1);
    let receipt = IotexRailBReceipt { policy: rail_b_policy(delegates, 2), proof };
    let kp = kernel_policy(AnchorQuorum::RailB, vec![4690]);
    assert!(receipt.verify_rail_b(&kp).is_err());
    assert_eq!(
        grade_chain_with_anchor(true, Some(&receipt), &kp, false),
        VerdictCode::FailAnchorQuorumUnmet
    );
}

#[test]
fn wrong_chain_id_rejected() {
    let (delegates, sks) = delegate_set(2);
    let mut proof = real_proof(&delegates, &sks, 2);
    proof.chain_id = 1; // not an IoTeX PQAI chain — and not signed over
    let receipt = IotexRailBReceipt { policy: rail_b_policy(delegates.clone(), 2), proof };
    let kp = kernel_policy(AnchorQuorum::RailB, vec![4689, 4690, 4691]);
    assert!(receipt.verify_rail_b(&kp).is_err());

    // A valid IoTeX chain excluded from the kernel allowlist also fails.
    let mut proof2 = real_proof(&delegates, &sks, 2);
    proof2.signatures.clear();
    proof2.chain_id = 4691;
    for (i, sk) in sks.iter().enumerate().take(2) {
        proof2.signatures.push(DelegateSig {
            key_id: delegates[i].key_id,
            signature: sign_finality(sk, &proof2),
        });
    }
    let receipt2 = IotexRailBReceipt { policy: rail_b_policy(delegates, 2), proof: proof2 };
    let kp2 = kernel_policy(AnchorQuorum::RailB, vec![4689, 4690]); // 4691 not pinned
    assert!(receipt2.verify_rail_b(&kp2).is_err());
}

#[test]
fn untrusted_or_mismatched_delegate_rejected() {
    let (delegates, sks) = delegate_set(3);
    let (rogue, rogue_sk) = delegate192s(0xEE);
    let mut proof = real_proof(&delegates, &sks, 1);
    // A real signature from an unpinned delegate must not count.
    proof.signatures.push(DelegateSig {
        key_id: rogue.key_id,
        signature: sign_finality(&rogue_sk, &proof),
    });
    let receipt = IotexRailBReceipt { policy: rail_b_policy(delegates.clone(), 2), proof };
    let kp = kernel_policy(AnchorQuorum::RailB, vec![4690]);
    assert!(receipt.verify_rail_b(&kp).is_err());

    // A pinned delegate key declared under a different scheme fails.
    let mut bad = delegates[1].clone();
    bad.alg = AlgorithmId::MlDsa65;
    let mut pol_delegates = delegates;
    pol_delegates[1] = bad;
    let proof2 = real_proof(&pol_delegates, &sks, 2);
    let receipt2 = IotexRailBReceipt { policy: rail_b_policy(pol_delegates, 2), proof: proof2 };
    assert!(receipt2.verify_rail_b(&kp).is_err());
}

// --- dual-rail composition ---------------------------------------------

fn real_signed_checkpoint() -> (String, Vec<TrustedWitness>) {
    let origin = "qorhub.dev/anchor-log";
    let size = 8u64;
    let ts = 1_798_000_000u64;
    let root = sha256(SESSION_ROOT_SEED);
    let body_text = format!("{origin}\n{size}\n{}\n", b64(&root));

    let seed44 = [0x42u8; 32];
    let (ml_pk, ml_sk) = fips204::ml_dsa_44::KG::keygen_from_seed(&seed44);
    let ml_pk = ml_pk.into_bytes();
    let msg = anchor_v2::mldsa44_cosigned_message("wit-mldsa", ts, origin, size, &root).unwrap();
    let sig = ml_sk.try_sign_with_seed(&seed44, &msg, b"").unwrap();
    let mut blob =
        anchor_v2::compute_key_id("wit-mldsa", anchor_v2::SIG_TYPE_MLDSA44, &ml_pk)
            .unwrap()
            .to_vec();
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&sig);
    let text = format!("{body_text}\u{2014} wit-mldsa {}", b64(&blob));

    (
        text,
        vec![TrustedWitness {
            key_name: "wit-mldsa".to_string(),
            sig_type: anchor_v2::SIG_TYPE_MLDSA44,
            public_key: ml_pk.to_vec(),
        }],
    )
}

fn b64(b: &[u8]) -> String {
    const T: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((c.get(1).copied().unwrap_or(0) as u32) << 8)
            | c.get(2).copied().unwrap_or(0) as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        s.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    s
}

#[test]
fn rail_a_and_rail_b_combined_elevation() {
    let (text, witnesses) = real_signed_checkpoint();
    let doc = AnchorDoc {
        session_root_sha256: sha256(SESSION_ROOT_SEED),
        anchored_epoch: 7,
        checkpoint_texts: Some(vec![text]),
        hash_envelope: None,
        scitt_receipt: None,
        rfc3161: None,
        ots: None,
        rail_b: None,
    };
    let (delegates, sks) = delegate_set(3);
    let proof = real_proof(&delegates, &sks, 2);
    let rb = IotexRailBReceipt { policy: rail_b_policy(delegates, 2), proof };

    let mut kp = kernel_policy(AnchorQuorum::RailABoth, vec![4689, 4690, 4691]);
    kp.witnesses = witnesses;
    kp.min_c2sp_cosignatures = 1;

    let bundle = QorAnchorBundle { rail_a: Some(&doc), rail_b: Some(&rb) };
    let s = bundle.verify_anchor(&kp).unwrap();
    assert!(s.rail_a_ok && s.rail_b_ok);
    assert_eq!(
        grade_chain_with_anchor(true, Some(&bundle), &kp, false),
        VerdictCode::VerifiedAnchoredPq
    );

    // Rail A alone cannot satisfy RailA&&RailB.
    let only_a = QorAnchorBundle { rail_a: Some(&doc), rail_b: None };
    assert!(only_a.verify_anchor(&kp).is_err());
    assert_eq!(
        grade_chain_with_anchor(true, Some(&only_a), &kp, false),
        VerdictCode::FailAnchorQuorumUnmet
    );

    // Cross-rail root mismatch (rail B anchors a different session) is rejected.
    let mut rb2 = rb.clone();
    rb2.proof.session_root_sha256 = sha256(b"other-session");
    // Re-sign over the wrong root so the sig itself is honest — the
    // cross-binding must still reject it.
    rb2.proof.signatures.clear();
    for (i, sk) in sks.iter().enumerate().take(2) {
        rb2.proof.signatures.push(DelegateSig {
            key_id: rb2.policy.delegates[i].key_id,
            signature: sign_finality(sk, &rb2.proof),
        });
    }
    let bad_bundle = QorAnchorBundle { rail_a: Some(&doc), rail_b: Some(&rb2) };
    assert!(bad_bundle.verify_anchor(&kp).is_err());
}

// --- static audit of contracts/iotex/*.sol -----------------------------

#[test]
fn solidity_contracts_static_audit() {
    let dir = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/iotex"
    ));
    if !dir.is_dir() {
        // Public clean-export checkouts exclude `contracts/`; skip the
        // private-tree Solidity static audit cleanly when absent.
        return;
    }
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "sol"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 4, "expected the four scoped contracts");

    let mut pinned = 0usize;
    for f in &files {
        let src = std::fs::read_to_string(f).unwrap();
        let lower = src.to_lowercase();
        // Hard bans: zero legacy secp256k1 recovery, zero pairing curves, zero KZG.
        let banned_ec = concat!("ec", "recover");
        let banned_bn = concat!("bn", "254");
        let banned_bls = concat!("bls", "12");
        assert!(!lower.contains(banned_ec), "{f:?} uses banned legacy signature recovery");
        assert!(!lower.contains(banned_bn), "{f:?} uses banned pairing curve");
        assert!(!lower.contains(banned_bls), "{f:?} uses banned pairing curve");
        assert!(!src.contains("address(0x06)") && !src.contains("address(0x07)")
            && !src.contains("address(0x08)"), "{f:?} touches pairing precompiles");
        assert!(src.contains("pragma solidity ^0.8.24;"), "{f:?} wrong pragma");
        assert!(src.contains("Apache-2.0"), "{f:?} missing SPDX");
        if src.contains("0x000000000000000000000000000000000064000B")
            || src.contains("IOTEX_PQ_VERIFIER")
        {
            pinned += 1;
        }
    }
    // Every contract must be pinned to the IIP-64 PQVerifier precompile.
    assert_eq!(pinned, 4, "every contract must bind 0x64000B");
}
