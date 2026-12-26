//! Wave W1 PR-level outbox Merkle root C2SP checkpoint verification tests.

use ed25519_dalek::{Signer, SigningKey};
use qor_anchor::outbox_anchor::verify_pr_outbox_checkpoints;
use qor_anchor::AnchorError;
use qor_verify_core::anchor_v2::{
    b64_encode, compute_key_id, ed25519_cosigned_message, TrustedWitness, SIG_TYPE_ED25519,
};
use qor_verify_core::verdict_v2::VerdictCode;
use qor_verify_core::VerifyError;

const ORIGIN: &str = "qorhub.dev/log/v2";

fn sign_ed25519_checkpoint(
    origin: &str,
    tree_size: u64,
    root: &[u8; 32],
    witness_name: &str,
    sk: &SigningKey,
    ts: u64,
) -> (String, TrustedWitness) {
    let pk = sk.verifying_key().to_bytes().to_vec();
    let w = TrustedWitness {
        key_name: witness_name.to_string(),
        sig_type: SIG_TYPE_ED25519,
        public_key: pk.clone(),
    };
    let root_b64 = b64_encode(root);
    let body_text = format!("{origin}\n{tree_size}\n{root_b64}\n");
    let msg = ed25519_cosigned_message(ts, &body_text);
    let sig = sk.sign(&msg).to_bytes();
    let kid = compute_key_id(witness_name, SIG_TYPE_ED25519, &pk).unwrap();
    let mut blob = Vec::with_capacity(4 + 8 + 64);
    blob.extend_from_slice(&kid);
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&sig);
    let text = format!("{body_text}\u{2014} {witness_name} {}\n", b64_encode(&blob));
    (text, w)
}

fn forge_ed25519_checkpoint(
    origin: &str,
    tree_size: u64,
    root: &[u8; 32],
    w: &TrustedWitness,
    ts: u64,
) -> String {
    let root_b64 = b64_encode(root);
    let body_text = format!("{origin}\n{tree_size}\n{root_b64}\n");
    let kid = compute_key_id(&w.key_name, SIG_TYPE_ED25519, &w.public_key).unwrap();
    let mut blob = Vec::with_capacity(4 + 8 + 64);
    blob.extend_from_slice(&kid);
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&[0u8; 64]);
    format!("{body_text}\u{2014} {} {}\n", w.key_name, b64_encode(&blob))
}

#[test]
fn unanchored_outbox_root_grades_honestly_unanchored() {
    let root = [0x42u8; 32];
    let res = verify_pr_outbox_checkpoints(root, 0, &[], ORIGIN, &[], 0).expect("unanchored ok");
    assert_eq!(res.checkpoint_count, 0);
    assert_eq!(res.verdict, VerdictCode::CryptographicChainValidUnanchored);
}

#[test]
fn consistent_checkpoints_respect_cryptographic_witness_gate() {
    let root = [0x42u8; 32];
    let sk = SigningKey::from_bytes(&[0x5au8; 32]);
    let (signed_cp, witness) =
        sign_ed25519_checkpoint(ORIGIN, 42, &root, "witness-ed-1", &sk, 1_798_000_000);
    let forged_cp = forge_ed25519_checkpoint(ORIGIN, 42, &root, &witness, 1_798_000_000);

    let empty_origin = verify_pr_outbox_checkpoints(
        root,
        42,
        std::slice::from_ref(&signed_cp),
        "",
        std::slice::from_ref(&witness),
        1,
    )
    .expect_err("empty expected_origin must fail closed");
    assert!(matches!(empty_origin, AnchorError::Missing("expected_origin")));

    let forged = verify_pr_outbox_checkpoints(
        root,
        42,
        std::slice::from_ref(&forged_cp),
        ORIGIN,
        std::slice::from_ref(&witness),
        1,
    )
    .expect("forged cosignature is graded, not a parse error");
    assert_eq!(forged.verdict, VerdictCode::FailAnchorQuorumUnmet);

    let anchored = verify_pr_outbox_checkpoints(root, 42, &[signed_cp], ORIGIN, &[witness], 1)
        .expect("real signed checkpoint upgrades");
    assert_eq!(anchored.verdict, VerdictCode::VerifiedAnchoredPq);
}

#[test]
fn split_view_checkpoints_fail_closed() {
    let root = [0x42u8; 32];
    let sk = SigningKey::from_bytes(&[0x5au8; 32]);
    let (cp_a, _) = sign_ed25519_checkpoint(ORIGIN, 42, &root, "witness-ed-1", &sk, 1_798_000_000);
    let other_root = [0x43u8; 32];
    let (cp_b, witness) =
        sign_ed25519_checkpoint(ORIGIN, 42, &other_root, "witness-ed-1", &sk, 1_798_000_000);

    let err = verify_pr_outbox_checkpoints(root, 42, &[cp_a, cp_b], ORIGIN, &[witness], 1)
        .expect_err("split-view checkpoints must fail closed");
    assert!(matches!(err, AnchorError::Verify(VerifyError::SchemaError)));
}

#[test]
fn empty_tree_size_zero_signed_checkpoint_cannot_anchor() {
    let root = qor_verify_core::merkle_v2::empty_root();
    let unanchored = verify_pr_outbox_checkpoints(root, 0, &[], ORIGIN, &[], 0)
        .expect("empty checkpoints stay unanchored");
    assert_eq!(
        unanchored.verdict,
        VerdictCode::CryptographicChainValidUnanchored
    );

    let sk = SigningKey::from_bytes(&[0x5au8; 32]);
    let (signed_cp, witness) =
        sign_ed25519_checkpoint(ORIGIN, 0, &root, "witness-ed-empty", &sk, 1_798_000_000);
    let err = verify_pr_outbox_checkpoints(
        root,
        0,
        std::slice::from_ref(&signed_cp),
        ORIGIN,
        std::slice::from_ref(&witness),
        1,
    )
    .expect_err("signed tree_size=0 checkpoint must fail closed");
    assert!(matches!(err, AnchorError::Missing("expected_tree_size")));
}
