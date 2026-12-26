//! Wave W2 (`T-0297`) `qor.bundle.v2` kernel tests.

use qor_verify_core::{bundle_v2_summary_json, verify_bundle_v2, VerdictCode};

const SESSION: &str = include_str!("../../../web/check/samples/v2/session-128.json");
const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TREE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const POLICY: &str = r#"{"required_roles":["BUILDER","WITNESS","REVIEWER","MERGE_AUTHORITY"],"schema":"qor.sod_policy.v1","seats":[{"role":"BUILDER","root_controllers":[{"id":"did:kel:builder","kind":"KERI_KEL"}]},{"role":"WITNESS","root_controllers":[{"id":"did:kel:witness","kind":"KERI_KEL"}]},{"role":"REVIEWER","root_controllers":[{"id":"did:kel:reviewer","kind":"KERI_KEL"}]},{"role":"MERGE_AUTHORITY","root_controllers":[{"id":"did:kel:merge","kind":"KERI_KEL"}]}]}"#;

fn key_for(scid: &str) -> &'static str {
    match scid {
        "did:kel:builder" | "did:kel:shared" => "ERERERERERERERERERERERERERERERERERERERERERE",
        "did:kel:witness" => "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
        "did:kel:reviewer" => "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM",
        "did:kel:merge" => "REREREREREREREREREREREREREREREREREREREREREQ",
        _ => "ERERERERERERERERERERERERERERERERERERERERERE",
    }
}

fn kel(scid: &str) -> String {
    format!(
        "{{\"current_keys\":[{{\"alg\":\"ed25519-strict\",\"pub_b64u\":\"{}\"}}],\"current_threshold\":\"1\",\"event_type\":\"inception\",\"next_key_digests\":[\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"],\"next_threshold\":\"1\",\"prev_event_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"schema\":\"qorhub.kel.v2\",\"scid\":\"{scid}\",\"seq\":0}}",
        key_for(scid)
    )
}

fn bundle(builder: &str, witness: &str, reviewer: &str, merge: Option<&str>) -> String {
    let merge_part = match merge {
        Some(scid) => format!("\"MERGE_AUTHORITY\":[{}],", kel(scid)),
        None => String::new(),
    };
    format!(
        "{{\"head_sha\":\"{HEAD}\",\"kel_logs\":{{\"BUILDER\":[{}],{merge_part}\"REVIEWER\":[{}],\"WITNESS\":[{}]}},\"schema\":\"qor.bundle.v2\",\"session\":{SESSION},\"tree_sha256\":\"{TREE}\"}}",
        kel(builder),
        kel(reviewer),
        kel(witness)
    )
}

fn check(doc: &str, head: &str, tree: &str) -> qor_verify_core::BundleV2Summary {
    verify_bundle_v2(doc, head, tree, "", POLICY)
}

#[test]
fn happy_bundle_is_unanchored_chain() {
    let doc = bundle(
        "did:kel:builder",
        "did:kel:witness",
        "did:kel:reviewer",
        Some("did:kel:merge"),
    );
    let sum = check(&doc, HEAD, TREE);
    assert_eq!(sum.verdict, VerdictCode::CryptographicChainValidUnanchored);
    assert!(!sum.honest_limits.is_empty());
    let json = bundle_v2_summary_json(&sum);
    assert!(json.contains("\"verdict\":\"CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED\""));
    assert!(json.contains("\"ok\":true"));
}

#[test]
fn builder_reviewer_kel_root_collision_is_sod_fail() {
    let doc = bundle(
        "did:kel:shared",
        "did:kel:witness",
        "did:kel:shared",
        Some("did:kel:merge"),
    );
    let sum = check(&doc, HEAD, TREE);
    assert_eq!(sum.verdict, VerdictCode::FailSodViolation);
    assert_eq!(sum.detail, "KEL_ROOT_COLLISION");
}

#[test]
fn dual_pin_mismatch_fails_closed() {
    let doc = bundle(
        "did:kel:builder",
        "did:kel:witness",
        "did:kel:reviewer",
        Some("did:kel:merge"),
    );
    let sum = check(&doc, "cccccccccccccccccccccccccccccccccccccccc", TREE);
    assert_eq!(sum.verdict, VerdictCode::FailSodViolation);
    assert_eq!(sum.detail, "HEAD_SHA_MISMATCH");
}

#[test]
fn empty_pins_fail_closed() {
    let doc = bundle(
        "did:kel:builder",
        "did:kel:witness",
        "did:kel:reviewer",
        Some("did:kel:merge"),
    );
    let sum = verify_bundle_v2(&doc, "", TREE, "", POLICY);
    assert_eq!(sum.verdict, VerdictCode::FailSodViolation);
    assert_eq!(sum.detail, "HEAD_SHA_PIN_REQUIRED");
    let sum = verify_bundle_v2(&doc, HEAD, "", "", POLICY);
    assert_eq!(sum.detail, "TREE_SHA256_PIN_REQUIRED");
}

#[test]
fn whitespace_and_case_scid_alias_collides() {
    let doc = bundle(
        "did:kel:shared",
        "did:kel:witness",
        "DID:KEL:SHARED",
        Some("did:kel:merge"),
    );
    let sum = check(&doc, HEAD, TREE);
    assert_eq!(sum.verdict, VerdictCode::FailSodViolation);
    assert_eq!(sum.detail, "KEL_ROOT_COLLISION");

    let spaced = bundle(
        "did:kel:shared ",
        "did:kel:witness",
        "did:kel:shared",
        Some("did:kel:merge"),
    );
    let sum = check(&spaced, HEAD, TREE);
    assert_eq!(sum.verdict, VerdictCode::FailSodViolation);
    assert_eq!(sum.detail, "KEL_ROOT_COLLISION");
}

#[test]
fn omitted_merge_authority_fails_closed() {
    let doc = bundle(
        "did:kel:builder",
        "did:kel:witness",
        "did:kel:reviewer",
        None,
    );
    let sum = check(&doc, HEAD, TREE);
    assert_eq!(sum.verdict, VerdictCode::FailSodViolation);
    assert_eq!(sum.detail, "KEL_ROLE_MISSING");
}

#[test]
fn duplicate_keys_and_trailing_junk_fail_closed() {
    let doc = bundle(
        "did:kel:builder",
        "did:kel:witness",
        "did:kel:reviewer",
        Some("did:kel:merge"),
    );
    let dup = doc.replacen("\"schema\":\"qor.bundle.v2\"", "\"schema\":\"qor.bundle.v2\",\"schema\":\"qor.bundle.v2\"", 1);
    let sum = check(&dup, HEAD, TREE);
    assert_eq!(sum.verdict, VerdictCode::FailNonCanonicalJcs);
    let junk = format!("{doc} trailing");
    let sum = check(&junk, HEAD, TREE);
    assert_eq!(sum.verdict, VerdictCode::FailNonCanonicalJcs);
}

#[test]
fn bundle_byte_cap_fails_closed() {
    let mut doc = bundle(
        "did:kel:builder",
        "did:kel:witness",
        "did:kel:reviewer",
        Some("did:kel:merge"),
    );
    doc.push_str(&" ".repeat(1_048_577));
    let sum = check(&doc, HEAD, TREE);
    assert_eq!(sum.verdict, VerdictCode::FailNonCanonicalJcs);
    assert_eq!(sum.detail, "BUNDLE_CAP");
}

#[test]
fn non_canonical_scid_is_sod_fail_and_chain_error_stays_kel_duplicity() {
    for bad_scid in [" ", "\\t ", "", "did:kel:a b"] {
        let doc = bundle(
            bad_scid,
            "did:kel:witness",
            "did:kel:reviewer",
            Some("did:kel:merge"),
        );
        let sum = check(&doc, HEAD, TREE);
        assert_eq!(sum.verdict, VerdictCode::FailSodViolation, "scid={bad_scid:?}");
        assert_eq!(sum.detail, "KEL_ROOT_INVALID", "scid={bad_scid:?}");
    }

    // Real KEL chain errors (e.g. non-zero prev_event_sha256 on inception)
    // still fail closed with FAIL_KEL_DUPLICITY / KEL_CHAIN_INVALID.
    let valid_doc = bundle(
        "did:kel:builder",
        "did:kel:witness",
        "did:kel:reviewer",
        Some("did:kel:merge"),
    );
    let broken_chain = valid_doc.replacen(
        "\"prev_event_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"",
        "\"prev_event_sha256\":\"1111111111111111111111111111111111111111111111111111111111111111\"",
        1,
    );
    let sum = check(&broken_chain, HEAD, TREE);
    assert_eq!(sum.verdict, VerdictCode::FailKelDuplicity);
    assert_eq!(sum.detail, "KEL_CHAIN_INVALID");
}

fn b64url_enc(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
        out.push(TBL[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        out.push(TBL[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn kel_with_pub(scid: &str, pub_b64u: &str) -> String {
    format!(
        "{{\"current_keys\":[{{\"alg\":\"ed25519-strict\",\"pub_b64u\":\"{pub_b64u}\"}}],\"current_threshold\":\"1\",\"event_type\":\"inception\",\"next_key_digests\":[\"sha256:0000000000000000000000000000000000000000000000000000000000000000\"],\"next_threshold\":\"1\",\"prev_event_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"schema\":\"qorhub.kel.v2\",\"scid\":\"{scid}\",\"seq\":0}}"
    )
}

fn bundle_with_taint(merge_pub_b64: &str, taint_binding_json: &str) -> String {
    format!(
        "{{\"head_sha\":\"{HEAD}\",\"kel_logs\":{{\"BUILDER\":[{}],\"MERGE_AUTHORITY\":[{}],\"REVIEWER\":[{}],\"WITNESS\":[{}]}},\"schema\":\"qor.bundle.v2\",\"session\":{SESSION},\"taint_binding\":{taint_binding_json},\"tree_sha256\":\"{TREE}\"}}",
        kel("did:kel:builder"),
        kel_with_pub("did:kel:merge", merge_pub_b64),
        kel("did:kel:reviewer"),
        kel("did:kel:witness"),
    )
}

fn sign_declass(
    sk: &ed25519_dalek::SigningKey,
    role: &str,
    path: &str,
    blob: &str,
    products_root: &str,
) -> String {
    use ed25519_dalek::Signer;
    let pk = sk.verifying_key().to_bytes();
    let mut kbuf = [0u8; 78];
    let kn = qor_verify_core::keyid_ascii(qor_verify_core::AlgorithmId::Ed25519Strict, &pk, &mut kbuf)
        .expect("keyid");
    let kid = core::str::from_utf8(&kbuf[..kn]).expect("utf8");
    let payload = format!(
        "{{\"approver_did\":\"did:kel:merge\",\"blob_sha256\":\"{blob}\",\"from_tier\":\"UNTRUSTED_EXTERNAL\",\"path\":\"{path}\",\"products_root\":\"{products_root}\",\"reason\":\"reviewed\",\"role\":\"{role}\",\"schema\":\"qor.declassification.v1\",\"to_tier\":\"USER_DIRECT\"}}"
    );
    let pt = b"application/vnd.qorhub.declassification.v1+json";
    let mut pae = vec![0u8; qor_verify_core::dsse_v2::pae_len(pt, payload.as_bytes())];
    let n = qor_verify_core::dsse_v2::pae_write(pt, payload.as_bytes(), &mut pae).expect("pae");
    pae.truncate(n);
    let sig = sk.sign(&pae).to_bytes();
    let env = format!(
        "{{\"envelopeVersion\":\"qor.dsse.v2\",\"payload\":\"{}\",\"payloadEncoding\":\"base64url\",\"payloadType\":\"application/vnd.qorhub.declassification.v1+json\",\"signatures\":[{{\"alg\":\"ed25519-strict\",\"keyid\":\"{kid}\",\"sig\":\"{}\"}}]}}",
        b64url_enc(payload.as_bytes()),
        b64url_enc(&sig),
    );
    b64url_enc(env.as_bytes())
}

#[test]
fn w4_sc02_bundle_unwitnessed_file_is_tainted_autonomous_action() {
    let ma_sk = ed25519_dalek::SigningKey::from_bytes(&[0x77; 32]);
    let ma_pub = b64url_enc(&ma_sk.verifying_key().to_bytes());
    let tb = r#"{"modified_files":[{"blob_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","path":"src/unwitnessed.rs"}],"witnessed_taints":[]}"#;
    let doc = bundle_with_taint(&ma_pub, tb);
    let sum = check(&doc, HEAD, TREE);
    assert_eq!(sum.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(sum.detail, "UNWITNESSED_FILE_QUARANTINED");
}

#[test]
fn w4_sc03_bundle_signed_merge_authority_declassification_passes_and_forged_fails() {
    let ma_sk = ed25519_dalek::SigningKey::from_bytes(&[0x88; 32]);
    let ma_pub = b64url_enc(&ma_sk.verifying_key().to_bytes());
    let other_sk = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let blob = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let prod = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    // Forged signature (signed by wrong key) fails closed.
    let forged = sign_declass(&other_sk, "MERGE_AUTHORITY", "src/derived.rs", blob, prod);
    let tb_bad = format!(
        "{{\"declassifications\":[\"{forged}\"],\"modified_files\":[{{\"blob_sha256\":\"{blob}\",\"path\":\"src/derived.rs\"}}],\"witnessed_taints\":[{{\"blob_sha256\":\"{blob}\",\"path\":\"src/derived.rs\",\"products_root\":\"{prod}\",\"taint_tier\":\"UNTRUSTED_EXTERNAL\"}}]}}"
    );
    let sum_bad = check(&bundle_with_taint(&ma_pub, &tb_bad), HEAD, TREE);
    assert_eq!(sum_bad.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(sum_bad.detail, "TAINTED_WRITE_REQUIRES_MERGE_AUTHORITY");

    // Valid MERGE_AUTHORITY signature bound to exact (path, blob, products_root) passes.
    let valid = sign_declass(&ma_sk, "MERGE_AUTHORITY", "src/derived.rs", blob, prod);
    let tb_good = format!(
        "{{\"declassifications\":[\"{valid}\"],\"modified_files\":[{{\"blob_sha256\":\"{blob}\",\"path\":\"src/derived.rs\"}}],\"witnessed_taints\":[{{\"blob_sha256\":\"{blob}\",\"path\":\"src/derived.rs\",\"products_root\":\"{prod}\",\"taint_tier\":\"UNTRUSTED_EXTERNAL\"}}]}}"
    );
    let sum_good = check(&bundle_with_taint(&ma_pub, &tb_good), HEAD, TREE);
    assert_eq!(sum_good.verdict, VerdictCode::CryptographicChainValidUnanchored);
}

#[test]
fn w4_round2_taint_binding_null_and_non_array_declassifications_fail_closed() {
    let ma_sk = ed25519_dalek::SigningKey::from_bytes(&[0xaa; 32]);
    let ma_pub = b64url_enc(&ma_sk.verifying_key().to_bytes());

    // taint_binding: null fails closed with TAINT_BINDING_INVALID.
    let sum_null = check(&bundle_with_taint(&ma_pub, "null"), HEAD, TREE);
    assert_eq!(sum_null.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(sum_null.detail, "TAINT_BINDING_INVALID");

    // Non-array declassifications fails closed with TAINT_BINDING_INVALID.
    let tb_non_arr = r#"{"declassifications":"garbage","modified_files":[],"witnessed_taints":[]}"#;
    let sum_non_arr = check(&bundle_with_taint(&ma_pub, tb_non_arr), HEAD, TREE);
    assert_eq!(sum_non_arr.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(sum_non_arr.detail, "TAINT_BINDING_INVALID");

    // Non-string entry in declassifications fails closed with TAINT_BINDING_INVALID.
    let tb_non_str = r#"{"declassifications":[123],"modified_files":[],"witnessed_taints":[]}"#;
    let sum_non_str = check(&bundle_with_taint(&ma_pub, tb_non_str), HEAD, TREE);
    assert_eq!(sum_non_str.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(sum_non_str.detail, "TAINT_BINDING_INVALID");

    // Precedence parity: HEAD_SHA_MISMATCH takes precedence over unwitnessed file.
    let tb_unw = r#"{"modified_files":[{"blob_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","path":"src/unwitnessed.rs"}],"witnessed_taints":[]}"#;
    let sum_head = check(
        &bundle_with_taint(&ma_pub, tb_unw),
        "ffffffffffffffffffffffffffffffffffffffff",
        TREE,
    );
    assert_eq!(sum_head.verdict, VerdictCode::FailSodViolation);
    assert_eq!(sum_head.detail, "HEAD_SHA_MISMATCH");
}

#[test]
fn w4_round2_declassification_binds_approver_did_and_from_tier() {
    use ed25519_dalek::Signer;
    let ma_sk = ed25519_dalek::SigningKey::from_bytes(&[0xab; 32]);
    let ma_pk = ma_sk.verifying_key().to_bytes();
    let ma_pub = b64url_enc(&ma_pk);
    let mut kbuf = [0u8; 78];
    let kn = qor_verify_core::keyid_ascii(
        qor_verify_core::AlgorithmId::Ed25519Strict,
        &ma_pk,
        &mut kbuf,
    )
    .expect("keyid");
    let kid = core::str::from_utf8(&kbuf[..kn]).expect("utf8");
    let blob = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let prod = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    let sign_custom = |approver: &str, from_tier: &str| -> String {
        let payload = format!(
            r#"{{"approver_did":"{approver}","blob_sha256":"{blob}","from_tier":"{from_tier}","path":"src/derived.rs","products_root":"{prod}","reason":"reviewed","role":"MERGE_AUTHORITY","schema":"qor.declassification.v1","to_tier":"USER_DIRECT"}}"#
        );
        let pt = b"application/vnd.qorhub.declassification.v1+json";
        let mut pae = vec![0u8; qor_verify_core::dsse_v2::pae_len(pt, payload.as_bytes())];
        let n = qor_verify_core::dsse_v2::pae_write(pt, payload.as_bytes(), &mut pae).expect("pae");
        pae.truncate(n);
        let sig = ma_sk.sign(&pae).to_bytes();
        let env = format!(
            r#"{{"envelopeVersion":"qor.dsse.v2","payload":"{}","payloadEncoding":"base64url","payloadType":"application/vnd.qorhub.declassification.v1+json","signatures":[{{"alg":"ed25519-strict","keyid":"{kid}","sig":"{}"}}]}}"#,
            b64url_enc(payload.as_bytes()),
            b64url_enc(&sig),
        );
        b64url_enc(env.as_bytes())
    };

    // Wrong approver_did (not MERGE_AUTHORITY scid) fails closed.
    let bad_did = sign_custom("did:kel:someone-else", "UNTRUSTED_EXTERNAL");
    let tb_did = format!(
        r#"{{"declassifications":["{bad_did}"],"modified_files":[{{"blob_sha256":"{blob}","path":"src/derived.rs"}}],"witnessed_taints":[{{"blob_sha256":"{blob}","path":"src/derived.rs","products_root":"{prod}","taint_tier":"UNTRUSTED_EXTERNAL"}}]}}"#
    );
    let sum_did = check(&bundle_with_taint(&ma_pub, &tb_did), HEAD, TREE);
    assert_eq!(sum_did.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(sum_did.detail, "TAINTED_WRITE_REQUIRES_MERGE_AUTHORITY");

    // Wrong from_tier (witnessed QUARANTINED_CONFLICT vs from_tier UNTRUSTED_EXTERNAL) fails closed.
    let bad_from = sign_custom("did:kel:merge", "UNTRUSTED_EXTERNAL");
    let tb_from = format!(
        r#"{{"declassifications":["{bad_from}"],"modified_files":[{{"blob_sha256":"{blob}","path":"src/derived.rs"}}],"witnessed_taints":[{{"blob_sha256":"{blob}","path":"src/derived.rs","products_root":"{prod}","taint_tier":"QUARANTINED_CONFLICT"}}]}}"#
    );
    let sum_from = check(&bundle_with_taint(&ma_pub, &tb_from), HEAD, TREE);
    assert_eq!(sum_from.verdict, VerdictCode::TaintedAutonomousAction);
    assert_eq!(sum_from.detail, "TAINTED_WRITE_REQUIRES_MERGE_AUTHORITY");
}
