//! T-0281 QorTime leg: dual-signed RFC 10073 hybrid stamp derived from
//! the `hash_stamp.v1` shape. Legacy `hash_stamp.v1` checking stays
//! untouched; an optional anchor reference is evidence only and never
//! inflates the verdict.

use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use qor_trio_showcase::*;
use qor_verify_core::hash_stamp::HASH_STAMP_SCHEMA_V1;
use qor_verify_core::jcs::{canonicalize, sha256_hex, Value};
use qor_verify_core::session_v2::SessionVerifierV2;
use qor_verify_core::{
    keyid_ascii, m_prime, verify_hash_stamp_v1, AlgorithmId, VerifyError,
    RFC10073_LABEL,
};
use sha2::{Digest, Sha256};

const ML_SEED: [u8; 32] = [0x42; 32];
const ED_SEED: [u8; 32] = [0x24; 32];
const V1_SEED: [u8; 32] = [0x11; 32];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Deterministic showcase composite key material (ml || ed).
fn composite_key() -> (Vec<u8>, String) {
    let (ml_pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&ML_SEED);
    let ed_pk = SigningKey::from_bytes(&ED_SEED).verifying_key().to_bytes();
    let mut pk = ml_pk.into_bytes().to_vec();
    pk.extend_from_slice(&ed_pk);
    let mut kid = [0u8; 78];
    let kn = keyid_ascii(AlgorithmId::MlDsa65Ed25519Rfc10073, &pk, &mut kid).unwrap();
    (pk, core::str::from_utf8(&kid[..kn]).unwrap().to_string())
}

/// RFC 10073 composite signature over `msg` under the showcase key.
fn composite_sign(msg: &[u8]) -> Vec<u8> {
    let (_ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&ML_SEED);
    let ed_sk = SigningKey::from_bytes(&ED_SEED);
    let mut mp = [0u8; 127];
    let n = m_prime(b"", msg, &mut mp).unwrap();
    let ml_sig = ml_sk
        .try_sign_with_seed(&ML_SEED, &mp[..n], RFC10073_LABEL)
        .unwrap();
    let ed_sig = ed_sk.sign(&mp[..n]);
    let mut sig = ml_sig.to_vec();
    sig.extend_from_slice(&ed_sig.to_bytes());
    sig
}

fn digest64(seed: &str) -> String {
    hex(&Sha256::digest(seed.as_bytes()))
}

fn session_root() -> String {
    let mut sv = SessionVerifierV2::new();
    for i in 0..1518u64 {
        let d: [u8; 32] = Sha256::digest(format!("hop-{i}")).into();
        sv.add_hop_digest(&d).unwrap();
    }
    hex(&sv.merkle_root())
}

fn digests_value(with_session_root: bool) -> Value {
    let mut rows = vec![
        ("chunks".to_string(), Value::String("1518".to_string())),
        (
            "hand_timeline_head".to_string(),
            Value::String(digest64("hand-timeline-head")),
        ),
        (
            "hand_timeline_sha256".to_string(),
            Value::String(digest64("hand-timeline")),
        ),
    ];
    if with_session_root {
        rows.push((
            "session_merkle_root".to_string(),
            Value::String(session_root()),
        ));
    }
    Value::Object(rows)
}

/// Parts of a fully signed stamp — assemble with `assemble_stamp` and
/// an anchor built on the real `stamp_id`.
fn stamp_parts(with_session_root: bool) -> (Value, Vec<u8>, String, Vec<u8>, String, Vec<u8>) {
    let (pk, keyid) = composite_key();
    let payload = unsigned_payload_value(
        &keyid,
        &digest64("client-nonce"),
        1_767_225_600_000,
        42,
        &digest64("prev-ledger"),
        digests_value(with_session_root),
    );
    let u_bytes = canonicalize(&payload);
    let stamp_id = compute_stamp_id(&u_bytes).unwrap();
    let msg = signing_message(&u_bytes).unwrap();
    let sig = composite_sign(&msg);
    (payload, u_bytes, stamp_id, sig, keyid, pk)
}

fn build_stamp(with_session_root: bool, anchor: Option<Value>) -> (String, String, String) {
    let (payload, _u, stamp_id, sig, keyid, pk) = stamp_parts(with_session_root);
    let stamp = assemble_stamp(&payload, &keyid, &hex(&pk), &hex(&sig), &stamp_id, anchor);
    (stamp, keyid, stamp_id)
}

#[test]
fn hybrid_stamp_checks_out_and_stays_unanchored() {
    let (payload, _u, stamp_id, sig, keyid, pk) = stamp_parts(true);
    let anchor = anchor_ref_value(ANCHOR_RAIL_A, &stamp_id, "rekor:showcase-synthetic-entry");
    let stamp = assemble_stamp(&payload, &keyid, &hex(&pk), &hex(&sig), &stamp_id, Some(anchor));

    let summary = verify_hybrid_stamp(stamp.as_bytes(), &keyid).expect("stamp checks out");
    assert_eq!(summary.schema, HYBRID_STAMP_SCHEMA);
    assert_eq!(summary.stamp_id, stamp_id);
    assert_eq!(summary.keyid, keyid);
    assert_eq!(summary.anchor_rail.as_deref(), Some(ANCHOR_RAIL_A));
    assert_eq!(
        summary.session_merkle_root.as_deref(),
        Some(session_root().as_str())
    );
    assert_eq!(summary.issued_wall_ms, 1_767_225_600_000);
    assert_eq!(summary.ledger_seq, 42);
    assert_eq!(summary.verdict.name(), "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED");
}

#[test]
fn absent_anchor_same_verdict_no_inflation() {
    // Same stamp without any anchor member grades identically: a bare
    // reference can never lift the verdict above the unanchored band.
    let (stamp, keyid, _id) = build_stamp(true, None);
    let summary = verify_hybrid_stamp(stamp.as_bytes(), &keyid).unwrap();
    assert_eq!(summary.anchor_rail, None);
    assert_eq!(summary.verdict.name(), "CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED");
}

#[test]
fn legacy_v1_stamp_still_checks_out() {
    // The legacy path is untouched: a v1-shaped stamp passes
    // `verify_hash_stamp_v1`; a v2-shaped document fails its schema.
    let sk = SigningKey::from_bytes(&V1_SEED);
    let pub_hex = hex(&sk.verifying_key().to_bytes());
    let key_id = sha256_hex(&sk.verifying_key().to_bytes())[..16].to_string();

    let unsigned_raw = format!(
        "{{\"alg\":\"Ed25519\",\"claims\":{},\"client_nonce\":\"{}\",\"digests\":{{\"chunks\":120,\"hand_timeline_head\":\"{}\",\"hand_timeline_sha256\":\"{}\"}},\"issued_wall_ms\":1796980000000,\"key_id\":\"{key_id}\",\"ledger_seq\":42,\"prev_ledger_sha256\":\"{}\",\"schema\":\"{}\",\"service\":\"qortime-aux-hash-stamp\"}}",
        String::from_utf8(canonicalize(&Value::String(
            qor_verify_core::hash_stamp::HASH_STAMP_CLAIMS.to_string(),
        )))
        .unwrap(),
        digest64("nonce"),
        digest64("hth"),
        digest64("hts"),
        digest64("prev"),
        HASH_STAMP_SCHEMA_V1
    );
    let u_val = qor_verify_core::jcs::parse_strict(unsigned_raw.as_bytes()).unwrap();
    let u_bytes = canonicalize(&u_val);
    let u_str = String::from_utf8(u_bytes.clone()).unwrap();
    let stamp_id = sha256_hex(
        &qor_verify_core::hash_stamp::frame_domain_message(
            qor_verify_core::hash_stamp::HASH_STAMP_ID_LABEL,
            &u_bytes,
        )
        .unwrap(),
    );
    let sig_msg = qor_verify_core::hash_stamp::frame_domain_message(
        qor_verify_core::hash_stamp::HASH_STAMP_SIG_LABEL,
        &u_bytes,
    )
    .unwrap();
    let sig_hex = hex(&sk.sign(&sig_msg).to_bytes());
    let stamp_v1 = format!(
        "{{\"public_key\":\"{pub_hex}\",\"schema\":\"{HASH_STAMP_SCHEMA_V1}\",\"sig\":\"{sig_hex}\",\"stamp_id\":\"{stamp_id}\",\"unsigned_payload\":{u_str}}}"
    );
    let summary = verify_hash_stamp_v1(&stamp_v1, &pub_hex).expect("legacy stamp checks out");
    assert_eq!(summary.schema, HASH_STAMP_SCHEMA_V1);
    assert_eq!(summary.stamp_id, stamp_id);

    // A v2 document is not a v1 stamp (closed-set schema gate).
    let (v2_stamp, _k, _id) = build_stamp(true, None);
    assert_eq!(
        verify_hash_stamp_v1(&v2_stamp, &pub_hex),
        Err(VerifyError::HashStampSchemaInvalid)
    );
}

#[test]
fn negative_signature_stamp_id_keyid_and_pk() {
    let (stamp, keyid, _stamp_id) = build_stamp(true, None);

    // Flipped signature nibble.
    let flipped_sig = {
        let pos = stamp.find("\"sig\":\"").unwrap() + 7;
        let mut s = stamp.clone();
        let ch = if &s[pos..pos + 1] == "0" { "1" } else { "0" };
        s.replace_range(pos..pos + 1, ch);
        s
    };
    assert_eq!(
        verify_hybrid_stamp(flipped_sig.as_bytes(), &keyid),
        Err(VerifyError::BadSignature)
    );

    // Altered payload (ledger_seq "42" -> "43") keeps the old stamp_id.
    let altered_payload = stamp.replace("\"ledger_seq\":\"42\"", "\"ledger_seq\":\"43\"");
    assert_eq!(
        verify_hybrid_stamp(altered_payload.as_bytes(), &keyid),
        Err(VerifyError::StampIdMismatch)
    );

    // Caller pins a different keyid.
    let other_keyid = format!("qorkey:sha256:{}", digest64("not-the-key"));
    assert_eq!(
        verify_hybrid_stamp(stamp.as_bytes(), &other_keyid),
        Err(VerifyError::RoleKeyMismatch)
    );

    // pk that does not match the keyid thumbprint.
    let (ml_pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&[0x99; 32]);
    let mut pk_other = ml_pk.into_bytes().to_vec();
    pk_other.extend_from_slice(&SigningKey::from_bytes(&ED_SEED).verifying_key().to_bytes());
    let bad_pk_stamp = stamp.replace(&hex(&composite_key().0), &hex(&pk_other));
    assert_eq!(
        verify_hybrid_stamp(bad_pk_stamp.as_bytes(), &keyid),
        Err(VerifyError::BadKeyId)
    );
}

#[test]
fn anchor_member_gates() {
    let (payload, _u, stamp_id, sig, keyid, pk) = stamp_parts(true);
    let ok_anchor = anchor_ref_value(ANCHOR_RAIL_B, &stamp_id, "iotex:0x64000b:showcase");
    let stamp = assemble_stamp(
        &payload,
        &keyid,
        &hex(&pk),
        &hex(&sig),
        &stamp_id,
        Some(ok_anchor),
    );
    let summary = verify_hybrid_stamp(stamp.as_bytes(), &keyid).unwrap();
    assert_eq!(summary.anchor_rail.as_deref(), Some(ANCHOR_RAIL_B));

    // Anchor claiming a different subject digest fails closed, even
    // though the reference is evidence only.
    let wrong = anchor_ref_value(ANCHOR_RAIL_A, &digest64("other-subject"), "rekor:x");
    let bad = assemble_stamp(&payload, &keyid, &hex(&pk), &hex(&sig), &stamp_id, Some(wrong));
    assert_eq!(
        verify_hybrid_stamp(bad.as_bytes(), &keyid),
        Err(VerifyError::ParentHashMismatch)
    );

    // Unregistered rail name and non-object anchor members are schema
    // failures, not verdict changes.
    let bad_rail = stamp.replace("\"rail\":\"rail_b\"", "\"rail\":\"rail_c\"");
    assert_eq!(
        verify_hybrid_stamp(bad_rail.as_bytes(), &keyid),
        Err(VerifyError::HashStampSchemaInvalid)
    );
    let anchor_obj = format!(
        "{{\"rail\":\"rail_b\",\"ref\":\"iotex:0x64000b:showcase\",\"subject_sha256\":\"{stamp_id}\"}}"
    );
    let anchor_null = stamp.replace(&anchor_obj, "null");
    assert_eq!(
        verify_hybrid_stamp(anchor_null.as_bytes(), &keyid),
        Err(VerifyError::HashStampSchemaInvalid),
        "explicit null anchor is not an absent anchor"
    );
}
