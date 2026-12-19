use ed25519_dalek::{Signer, SigningKey};
use qor_verify_core::jcs::{canonicalize, parse_strict, sha256_hex};
use qor_verify_core::{
    frame_domain_message, verify_hash_stamp_v1, VerifyError, HASH_STAMP_CLAIMS,
    HASH_STAMP_ID_LABEL, HASH_STAMP_SCHEMA_V1, HASH_STAMP_SIG_LABEL,
};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn build_stamp(
    sk: &SigningKey,
    receipt_sha256: Option<&str>,
    chunks: Option<i64>,
    claims: &str,
    key_id_override: Option<&str>,
) -> (String, String, String) {
    let pub_bytes = sk.verifying_key().to_bytes();
    let pub_hex = hex(&pub_bytes);
    let key_id = key_id_override
        .map(str::to_owned)
        .unwrap_or_else(|| sha256_hex(&pub_bytes)[..16].to_owned());

    let mut digests_parts = vec![
        format!("\"hand_timeline_head\":\"{}\"", "11".repeat(32)),
        format!("\"hand_timeline_sha256\":\"{}\"", "22".repeat(32)),
        format!("\"frame_chain_head\":\"{}\"", "33".repeat(32)),
    ];
    if let Some(r) = receipt_sha256 {
        digests_parts.push(format!("\"receipt_sha256\":\"{r}\""));
    }
    if let Some(c) = chunks {
        digests_parts.push(format!("\"chunks\":{c}"));
    }
    let digests_json = format!("{{{}}}", digests_parts.join(","));

    let unsigned_raw = format!(
        "{{\"alg\":\"Ed25519\",\"claims\":{},\"client_nonce\":\"{}\",\"digests\":{},\"issued_wall_ms\":1796980000000,\"key_id\":\"{}\",\"ledger_seq\":42,\"prev_ledger_sha256\":\"{}\",\"schema\":\"{}\",\"service\":\"qortime-aux-hash-stamp\"}}",
        String::from_utf8(canonicalize(&qor_verify_core::Value::String(claims.into()))).unwrap(),
        "44".repeat(32),
        digests_json,
        key_id,
        "00".repeat(32),
        HASH_STAMP_SCHEMA_V1
    );
    let u_val = parse_strict(unsigned_raw.as_bytes()).unwrap();
    let u_bytes = canonicalize(&u_val);
    let u_str = String::from_utf8(u_bytes.clone()).unwrap();

    let stamp_id = sha256_hex(&frame_domain_message(HASH_STAMP_ID_LABEL, &u_bytes).unwrap());
    let sig_msg = frame_domain_message(HASH_STAMP_SIG_LABEL, &u_bytes).unwrap();
    let sig_hex = hex(&sk.sign(&sig_msg).to_bytes());

    let full = format!(
        "{{\"public_key\":\"{pub_hex}\",\"schema\":\"{HASH_STAMP_SCHEMA_V1}\",\"sig\":\"{sig_hex}\",\"stamp_id\":\"{stamp_id}\",\"unsigned_payload\":{u_str}}}"
    );
    (full, pub_hex, stamp_id)
}

#[test]
fn valid_stamp_passes_with_and_without_optional_digests() {
    let sk = key(11);
    let rsha = "aa".repeat(32);
    let (stamp, pub_hex, stamp_id) = build_stamp(&sk, Some(&rsha), Some(120), HASH_STAMP_CLAIMS, None);
    let summary = verify_hash_stamp_v1(&stamp, &pub_hex).unwrap();
    assert_eq!(summary.schema, HASH_STAMP_SCHEMA_V1);
    assert_eq!(summary.stamp_id, stamp_id);
    assert_eq!(summary.public_key, pub_hex);
    assert_eq!(summary.key_id, sha256_hex(&sk.verifying_key().to_bytes())[..16]);
    assert_eq!(summary.receipt_sha256.as_deref(), Some(rsha.as_str()));
    assert_eq!(summary.chunks, Some(120));
    assert_eq!(summary.claims, HASH_STAMP_CLAIMS);

    let (minimal, min_pub, _) = build_stamp(&sk, None, None, HASH_STAMP_CLAIMS, None);
    let min_summary = verify_hash_stamp_v1(&minimal, &min_pub).unwrap();
    assert_eq!(min_summary.receipt_sha256, None);
    assert_eq!(min_summary.chunks, None);
}

#[test]
fn negative_stamp_id_signature_key_and_schema_checks() {
    let sk = key(11);
    let other_sk = key(12);
    let rsha = "aa".repeat(32);
    let (stamp, pub_hex, stamp_id) = build_stamp(&sk, Some(&rsha), Some(10), HASH_STAMP_CLAIMS, None);
    let other_pub = hex(&other_sk.verifying_key().to_bytes());

    // Wrong pinned pubkey -> INTERFACE_ROLE_KEY_MISMATCH
    assert_eq!(
        verify_hash_stamp_v1(&stamp, &other_pub),
        Err(VerifyError::RoleKeyMismatch)
    );

    // Invalid pinned pubkey -> PINNED_PUBKEY_INVALID
    let non_curve_hex = format!("02{}", "ff".repeat(31));
    assert!(ed25519_dalek::VerifyingKey::from_bytes(
        &<[u8; 32]>::try_from(qor_verify_core::jcs::decode_hex(&non_curve_hex, 32).unwrap()).unwrap()
    )
    .is_err());
    for bad_pin in [
        pub_hex.to_uppercase(),
        pub_hex[..62].to_owned(),
        format!("{}zz", &pub_hex[..62]),
        non_curve_hex,
    ] {
        assert_eq!(
            verify_hash_stamp_v1(&stamp, &bad_pin),
            Err(VerifyError::PinnedPubkeyInvalid),
            "{bad_pin}"
        );
    }

    // Wrong key_id -> BAD_KEY_ID
    let (bad_kid_stamp, _, _) =
        build_stamp(&sk, Some(&rsha), Some(10), HASH_STAMP_CLAIMS, Some("0000000000000000"));
    assert_eq!(
        verify_hash_stamp_v1(&bad_kid_stamp, &pub_hex),
        Err(VerifyError::BadKeyId)
    );

    // Tampered payload without updating stamp_id -> STAMP_ID_MISMATCH
    let tampered_payload = stamp.replace("\"ledger_seq\":42", "\"ledger_seq\":43");
    assert_eq!(
        verify_hash_stamp_v1(&tampered_payload, &pub_hex),
        Err(VerifyError::StampIdMismatch)
    );

    // Tampered sig (valid stamp_id) -> BAD_SIGNATURE
    let flipped_sig = {
        let pos = stamp.find("\"sig\":\"").unwrap() + 7;
        let mut s = stamp.clone();
        let ch = if &s[pos..pos + 1] == "0" { "1" } else { "0" };
        s.replace_range(pos..pos + 1, ch);
        s
    };
    assert_eq!(
        verify_hash_stamp_v1(&flipped_sig, &pub_hex),
        Err(VerifyError::BadSignature)
    );

    // Recomputed stamp_id with old signature -> BAD_SIGNATURE
    let new_u_val = parse_strict(
        parse_strict(tampered_payload.as_bytes())
            .unwrap()
            .get("unsigned_payload")
            .map(|v| String::from_utf8(canonicalize(v)).unwrap())
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let recomputed_id =
        sha256_hex(&frame_domain_message(HASH_STAMP_ID_LABEL, &canonicalize(&new_u_val)).unwrap());
    let forged_id = tampered_payload.replace(&stamp_id, &recomputed_id);
    assert_eq!(
        verify_hash_stamp_v1(&forged_id, &pub_hex),
        Err(VerifyError::BadSignature)
    );

    // Altered claims -> HASH_STAMP_SCHEMA_INVALID
    let (bad_claims, _, _) = build_stamp(&sk, Some(&rsha), Some(10), "Wrong claims", None);
    assert_eq!(
        verify_hash_stamp_v1(&bad_claims, &pub_hex),
        Err(VerifyError::HashStampSchemaInvalid)
    );

    // Extra keys, null optional digest, out-of-range chunks -> HASH_STAMP_SCHEMA_INVALID
    for bad in [
        stamp.replace("\"schema\":", "\"extra\":1,\"schema\":"),
        stamp.replace("\"chunks\":10", "\"chunks\":null"),
        stamp.replace("\"chunks\":10", "\"chunks\":10000001"),
        stamp.replace("\"chunks\":10", "\"chunks\":-1"),
        stamp.replace("\"ledger_seq\":42", "\"ledger_seq\":-1"),
        stamp.replace("\"service\":\"qortime-aux-hash-stamp\"", "\"service\":\"other\""),
    ] {
        assert_eq!(
            verify_hash_stamp_v1(&bad, &pub_hex),
            Err(VerifyError::HashStampSchemaInvalid),
            "{bad}"
        );
    }

    // Strict JCS rejections
    assert_eq!(
        verify_hash_stamp_v1(&format!("\u{feff}{stamp}"), &pub_hex),
        Err(VerifyError::BomForbidden)
    );

    // Secret-key scan inside hash_stamp -> PRIVATE_KEY_FORBIDDEN
    for bad_secret_stamp in [
        stamp.replace("\"schema\":", "\"private_key\":\"00\",\"schema\":"),
        stamp.replace("\"service\":\"qortime-aux-hash-stamp\"", "\"service\":\"-----begin\x20private key-----\""),
    ] {
        assert_eq!(
            verify_hash_stamp_v1(&bad_secret_stamp, &pub_hex),
            Err(VerifyError::PrivateKeyForbidden),
            "{bad_secret_stamp}"
        );
    }
}
