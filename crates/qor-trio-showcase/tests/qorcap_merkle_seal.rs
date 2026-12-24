//! T-0281 QorCap leg: > 16-entry / > 64 KiB segment+chunk set compiled
//! into a `qor.session.v2` RFC 6962 Merkle seal; inclusion-path checks
//! pass for sampled leaves and fail on an altered segment/chunk.

use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use qor_trio_showcase::*;
use qor_verify_core::session_v2::{SessionVerifierV2, SESSION_PAYLOAD_TYPE};
use qor_verify_core::{
    keyid_ascii, m_prime, pae_sha256, pae_write, AlgorithmId, VerifyError,
    RFC10073_LABEL,
};
use sha2::{Digest, Sha256};

const ML_SEED: [u8; 32] = [0x42; 32];
const ED_SEED: [u8; 32] = [0x24; 32];

/// Deterministic synthetic composite signing pair (showcase-only).
fn composite_sign(msg: &[u8]) -> (Vec<u8>, Vec<u8>, String) {
    let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&ML_SEED);
    let ed_sk = SigningKey::from_bytes(&ED_SEED);
    let ed_pk = ed_sk.verifying_key().to_bytes();
    let mut pk = ml_pk.into_bytes().to_vec();
    pk.extend_from_slice(&ed_pk);

    let mut mp = [0u8; 127];
    let n = m_prime(b"", msg, &mut mp).unwrap();
    let ml_sig = ml_sk
        .try_sign_with_seed(&ML_SEED, &mp[..n], RFC10073_LABEL)
        .unwrap();
    let ed_sig = ed_sk.sign(&mp[..n]);
    let mut sig = ml_sig.to_vec();
    sig.extend_from_slice(&ed_sig.to_bytes());

    let mut kid = [0u8; 78];
    let kn = keyid_ascii(AlgorithmId::MlDsa65Ed25519Rfc10073, &pk, &mut kid).unwrap();
    (pk, sig, core::str::from_utf8(&kid[..kn]).unwrap().to_string())
}

fn content_digest(label: &str) -> String {
    hex(&Sha256::digest(label.as_bytes()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn segment_line(index: u64) -> Vec<u8> {
    format!(
        "{{\"content_sha256\":\"{}\",\"index\":\"{index}\",\"kind\":\"fmp4_segment\"}}",
        content_digest(&format!("qorcap.synthetic.segment.{index}"))
    )
    .into_bytes()
}

fn hid_line(index: u64) -> Vec<u8> {
    format!(
        "{{\"content_sha256\":\"{}\",\"controller\":\"dualsense_edge\",\"index\":\"{index}\",\"kind\":\"hid_chunk\"}}",
        content_digest(&format!("qorcap.synthetic.hid_chunk.{index}"))
    )
    .into_bytes()
}

/// Match #220105-shaped set: 878 fMP4 segments + 640 HID chunks.
fn match_stream() -> Vec<Vec<u8>> {
    let mut v = Vec::with_capacity(1518);
    for i in 0..878u64 {
        v.push(segment_line(i));
    }
    for i in 0..640u64 {
        v.push(hid_line(i));
    }
    v
}

#[test]
fn compiles_past_legacy_caps_into_session_seal() {
    let stream = match_stream();
    let refs: Vec<&[u8]> = stream.iter().map(Vec::as_slice).collect();

    // Legacy-cap evidence: the set is far beyond 16 entries / 64 KiB.
    assert!(refs.len() > 16, "must exceed the 16-entry cap");
    let total_bytes: usize = refs.iter().map(|r| r.len()).sum();
    assert!(total_bytes > 64 * 1024, "must exceed the 64 KiB cap");

    let seal = compile_entries(&refs).expect("stream compiles");
    assert_eq!(seal.hop_count, 1518);
    assert_ne!(seal.root, [0u8; 32]);

    // Sign the canonical closing seal record and re-check end to end.
    let payload = closing_seal_payload(0, seal.hop_count, true, &seal.root, None);
    let mut pae = [0u8; 4096 + 128];
    let n = pae_write(SESSION_PAYLOAD_TYPE, &payload, &mut pae).unwrap();
    let (pk, sig, keyid) = composite_sign(&pae[..n]);

    let mut sv = SessionVerifierV2::new();
    for d in &seal.leaf_digests {
        sv.add_hop_digest(d).unwrap();
    }
    assert_eq!(sv.merkle_root(), seal.root);
    sv.verify_seal_record(
        &payload,
        AlgorithmId::MlDsa65Ed25519Rfc10073,
        &keyid,
        &pk,
        &sig,
    )
    .expect("closing seal record checks out");
    assert_eq!(sv.seal_count(), 1);
}

#[test]
fn inclusion_checks_pass_for_sampled_leaves() {
    let stream = match_stream();
    let refs: Vec<&[u8]> = stream.iter().map(Vec::as_slice).collect();
    let seal = compile_entries(&refs).unwrap();
    let n = seal.leaf_digests.len() as u64;

    for &i in &[0u64, 1, 64, 877, 878, 1000, 1517] {
        let path = inclusion_path(&seal.leaf_digests, i).expect("in-range index");
        check_inclusion(&seal.leaf_digests[i as usize], i, n, &path, &seal.root)
            .unwrap_or_else(|e| panic!("leaf {i} inclusion check: {e}"));
    }

    // Single-leaf edge: empty path, root is the leaf hash.
    let single = [seal.leaf_digests[0]];
    let root = qor_verify_core::merkle_v2::merkle_root(&single).unwrap();
    check_inclusion(&single[0], 0, 1, &[], &root).expect("singleton tree");
}

/// Round-2 regression: the audit path must land exactly on the
/// declared tree boundary. A fold that stops above the root level
/// (truncated or mismatched `tree_size`) or that has siblings left
/// after reaching it is rejected before root equality is considered.
#[test]
fn inclusion_requires_exact_tree_boundary() {
    let digests: Vec<[u8; 32]> = (0..16u8).map(|i| [i; 32]).collect();

    // The Round-1 review repro: a valid index-0 two-leaf proof (one
    // sibling, real size-2 root) must NOT pass for tree_size = 3 —
    // the fold ends one level above that tree's root.
    let two = &digests[..2];
    let root2 = qor_verify_core::merkle_v2::merkle_root(two).unwrap();
    let path0 = inclusion_path(two, 0).unwrap();
    assert_eq!(path0.len(), 1);
    check_inclusion(&two[0], 0, 2, &path0, &root2).expect("honest 2-leaf proof");
    for wrong_size in 3..=8u64 {
        assert_eq!(
            check_inclusion(&two[0], 0, wrong_size, &path0, &root2),
            Err(VerifyError::PrevHashMismatch),
            "size-2 proof must not pass for declared size {wrong_size}"
        );
    }
    // Same repro against the real size-3 root.
    let root3 = qor_verify_core::merkle_v2::merkle_root(&digests[..3]).unwrap();
    assert_eq!(
        check_inclusion(&two[0], 0, 3, &path0, &root3),
        Err(VerifyError::PrevHashMismatch)
    );

    // The mirror case: a size-3 proof over-claims a size-2 tree — the
    // extra sibling runs past the root and is rejected mid-path.
    let three = &digests[..3];
    let path3 = inclusion_path(three, 0).unwrap();
    assert_eq!(path3.len(), 2);
    check_inclusion(&three[0], 0, 3, &path3, &root3).expect("honest 3-leaf proof");
    assert_eq!(
        check_inclusion(&three[0], 0, 2, &path3, &root3),
        Err(VerifyError::PrevHashMismatch),
        "size-3 proof must not pass for declared size 2"
    );

    // Extra siblings appended after an honest path are rejected even
    // with the real root pinned.
    let mut padded = path0.clone();
    padded.push([0xEE; 32]);
    assert_eq!(
        check_inclusion(&two[0], 0, 2, &padded, &root2),
        Err(VerifyError::PrevHashMismatch),
        "sibling beyond the root level"
    );
    // A size-1 tree needs an empty path; any sibling is extra.
    assert_eq!(
        check_inclusion(&two[0], 0, 1, &path0, &root2),
        Err(VerifyError::PrevHashMismatch)
    );

    // Every proper prefix of an honest path fails to reach the root
    // level for the declared size.
    let seven = &digests[..7];
    let root7 = qor_verify_core::merkle_v2::merkle_root(seven).unwrap();
    let path7 = inclusion_path(seven, 0).unwrap();
    for cut in 0..path7.len() {
        assert_eq!(
            check_inclusion(&seven[0], 0, 7, &path7[..cut], &root7),
            Err(VerifyError::PrevHashMismatch),
            "truncated path ({cut} of {} siblings)",
            path7.len()
        );
    }
    // And a 7-leaf proof fails for every other honest (size, root)
    // pair in both directions — short paths stop above the boundary,
    // same-length folds land on a different root, and over-long paths
    // carry extra siblings.
    for wrong_size in [2u64, 3, 5, 6, 8, 9, 16] {
        let wrong_root =
            qor_verify_core::merkle_v2::merkle_root(&digests[..wrong_size as usize]).unwrap();
        assert_eq!(
            check_inclusion(&seven[0], 0, wrong_size, &path7, &wrong_root),
            Err(VerifyError::PrevHashMismatch),
            "size-7 proof must not pass for declared size {wrong_size}"
        );
    }
}

/// Non-power-of-two boundary coverage: valid audit paths still land
/// exactly on the root for every leaf index at sizes 1..=8 (odd and
/// uneven trees included).
#[test]
fn inclusion_boundary_positive_for_uneven_sizes() {
    for n in 1usize..=8 {
        let digests: Vec<[u8; 32]> = (0..n as u64)
            .map(|i| pae_sha256(QORCAP_ENTRY_PAYLOAD_TYPE, format!("leaf.{n}.{i}").as_bytes()))
            .collect();
        let root = qor_verify_core::merkle_v2::merkle_root(&digests).unwrap();
        for i in 0..n as u64 {
            let path = inclusion_path(&digests, i).expect("in-range index");
            check_inclusion(&digests[i as usize], i, n as u64, &path, &root)
                .unwrap_or_else(|e| panic!("size {n} leaf {i}: {e}"));
        }
    }
}

#[test]
fn inclusion_checks_fail_on_altered_segment_or_chunk() {
    let stream = match_stream();
    let refs: Vec<&[u8]> = stream.iter().map(Vec::as_slice).collect();
    let seal = compile_entries(&refs).unwrap();
    let n = seal.leaf_digests.len() as u64;

    // Altered segment at index 10: recompute its leaf digest over a
    // modified line; the committed path no longer reaches the root.
    let altered = String::from_utf8(segment_line(10))
        .unwrap()
        .replace("\"index\":\"10\"", "\"index\":\"11\"")
        .into_bytes();
    let bad_leaf = pae_sha256(QORCAP_ENTRY_PAYLOAD_TYPE, &altered);
    let path = inclusion_path(&seal.leaf_digests, 10).unwrap();
    assert_eq!(
        check_inclusion(&bad_leaf, 10, n, &path, &seal.root),
        Err(VerifyError::PrevHashMismatch),
        "altered segment must fail the audit-path fold"
    );

    // Altered HID chunk at index 900 (second stream).
    let altered_hid = String::from_utf8(hid_line(22))
        .unwrap()
        .replace("\"index\":\"22\"", "\"index\":\"23\"")
        .into_bytes();
    let bad_hid_leaf = pae_sha256(QORCAP_ENTRY_PAYLOAD_TYPE, &altered_hid);
    let path = inclusion_path(&seal.leaf_digests, 900).unwrap();
    assert_eq!(
        check_inclusion(&bad_hid_leaf, 900, n, &path, &seal.root),
        Err(VerifyError::PrevHashMismatch),
        "altered HID chunk must fail the audit-path fold"
    );

    // Honest leaf, wrong index / tree size / claimed root.
    let path = inclusion_path(&seal.leaf_digests, 10).unwrap();
    assert_eq!(
        check_inclusion(&seal.leaf_digests[10], 11, n, &path, &seal.root),
        Err(VerifyError::PrevHashMismatch)
    );
    // Truncated audit path: the fold can no longer reach the root.
    assert_eq!(
        check_inclusion(&seal.leaf_digests[10], 10, n, &path[..path.len() - 1], &seal.root),
        Err(VerifyError::PrevHashMismatch)
    );
    assert_eq!(
        check_inclusion(&seal.leaf_digests[10], 10, n, &path, &[0u8; 32]),
        Err(VerifyError::PrevHashMismatch)
    );
    assert_eq!(
        check_inclusion(&seal.leaf_digests[10], n, n, &path, &seal.root),
        Err(VerifyError::SchemaError),
        "out-of-range leaf index"
    );
    assert!(inclusion_path(&seal.leaf_digests, n).is_none());
}

#[test]
fn entry_schema_gate_fails_closed() {
    let good_seg = segment_line(0);
    let good_hid = hid_line(0);
    assert_eq!(parse_entry(&good_seg).unwrap().kind, EntryKind::Fmp4Segment);
    assert_eq!(parse_entry(&good_hid).unwrap().kind, EntryKind::HidChunk);

    let cases: Vec<Vec<u8>> = vec![
        // unknown stream kind
        br#"{"content_sha256":"00","index":"0","kind":"audio_chunk"}"#.to_vec(),
        // plain DualSense is out of scope
        br#"{"content_sha256":"00","controller":"dualsense","index":"0","kind":"hid_chunk"}"#.to_vec(),
        // extra member
        br#"{"content_sha256":"00","extra":1,"index":"0","kind":"hid_chunk"}"#.to_vec(),
        // non-canonical member order
        br#"{"kind":"fmp4_segment","content_sha256":"00","index":"0"}"#.to_vec(),
        // short digest
        br#"{"content_sha256":"00","index":"0","kind":"fmp4_segment"}"#.to_vec(),
        // leading-zero index
        br#"{"content_sha256":"0000000000000000000000000000000000000000000000000000000000000000","index":"007","kind":"fmp4_segment"}"#.to_vec(),
        // integer index (must be a base-10 ASCII string)
        br#"{"content_sha256":"0000000000000000000000000000000000000000000000000000000000000000","index":7,"kind":"fmp4_segment"}"#.to_vec(),
    ];
    for (i, bad) in cases.iter().enumerate() {
        let err = parse_entry(bad).unwrap_err();
        assert!(
            matches!(
                err,
                VerifyError::ManifestSchemaInvalid | VerifyError::KeyOrderInvalid
            ),
            "case {i}: expected schema/order failure, got {err:?}"
        );
    }

    // The stream compiler gates on the same schema.
    let good = segment_line(0);
    let mut mixed: Vec<&[u8]> = vec![good.as_slice()];
    mixed.push(cases[0].as_slice());
    assert!(matches!(
        compile_entries(&mixed),
        Err(VerifyError::ManifestSchemaInvalid)
    ));
}

#[test]
fn seal_record_rejects_wrong_state() {
    let stream = match_stream();
    let refs: Vec<&[u8]> = stream.iter().map(Vec::as_slice).collect();
    let seal = compile_entries(&refs).unwrap();

    let payload = closing_seal_payload(0, seal.hop_count, true, &seal.root, None);
    let mut pae = [0u8; 4096 + 128];
    let n = pae_write(SESSION_PAYLOAD_TYPE, &payload, &mut pae).unwrap();
    let (pk, sig, keyid) = composite_sign(&pae[..n]);

    let mut fresh = SessionVerifierV2::new();
    for d in &seal.leaf_digests {
        fresh.add_hop_digest(d).unwrap();
    }

    // Wrong hop count in the record.
    let bad_hop = closing_seal_payload(0, seal.hop_count - 1, true, &seal.root, None);
    assert_eq!(
        fresh.verify_seal_record(
            &bad_hop,
            AlgorithmId::MlDsa65Ed25519Rfc10073,
            &keyid,
            &pk,
            &sig
        ),
        Err(VerifyError::SchemaError)
    );

    // Non-closed seal at an off-boundary hop.
    let off = closing_seal_payload(0, 1500, false, &seal.root, None);
    assert_eq!(
        fresh.verify_seal_record(
            &off,
            AlgorithmId::MlDsa65Ed25519Rfc10073,
            &keyid,
            &pk,
            &sig
        ),
        Err(VerifyError::SchemaError)
    );

    // Root commitment inconsistent with live state.
    let bad_root = closing_seal_payload(0, seal.hop_count, true, &[0u8; 32], None);
    assert_eq!(
        fresh.verify_seal_record(
            &bad_root,
            AlgorithmId::MlDsa65Ed25519Rfc10073,
            &keyid,
            &pk,
            &sig
        ),
        Err(VerifyError::PrevHashMismatch)
    );

    // Signature over a different payload.
    let other = closing_seal_payload(0, seal.hop_count, true, &[7u8; 32], None);
    let mut pae2 = [0u8; 4096 + 128];
    let n2 = pae_write(SESSION_PAYLOAD_TYPE, &other, &mut pae2).unwrap();
    let (_pk2, sig2, _k2) = composite_sign(&pae2[..n2]);
    assert_eq!(
        fresh.verify_seal_record(
            &payload,
            AlgorithmId::MlDsa65Ed25519Rfc10073,
            &keyid,
            &pk,
            &sig2
        ),
        Err(VerifyError::BadSignature)
    );
}
