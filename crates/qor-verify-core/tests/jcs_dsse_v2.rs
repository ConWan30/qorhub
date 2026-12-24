use qor_verify_core::{
    b64url_decode, b64url_decoded_len, canonicalize_v2_into, find_field_v2, pae_len,
    pae_sha256, pae_write, parse_envelope, u64_to_ascii, utf16_key_cmp, validate_v2,
    verify_pae_ed25519, FieldStatus, VerifyError,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

const WITNESS_PTYPE: &[u8] = b"application/vnd.qorhub.witness.v1+json";
const WITNESS_PAYLOAD: &[u8] =
    br#"{"argv":["pytest","-q"],"exit_code":0,"host_seq":42,"schema":"qor.witness.v1"}"#;
const PAYLOAD_B64: &str =
    "eyJhcmd2IjpbInB5dGVzdCIsIi1xIl0sImV4aXRfY29kZSI6MCwiaG9zdF9zZXEiOjQyLCJzY2hlbWEiOiJxb3Iud2l0bmVzcy52MSJ9";
const PAE_SHA256: [u8; 32] = [
    0xab, 0x91, 0x88, 0x64, 0xd1, 0xcd, 0x14, 0xcd, 0x08, 0x70, 0x66, 0xec, 0x6e, 0x0c, 0x37, 0x3d,
    0x62, 0xda, 0xba, 0x39, 0x2d, 0x4a, 0x54, 0x9c, 0xcf, 0x93, 0xd5, 0x7f, 0x1d, 0xbf, 0x89, 0x8e,
];
const PUBKEY_HEX: &str = "197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61";
const SIG_HEX: &str = "50d459779d82fc671ba8ebe7a9ca0e81134dd48ba3626190e5e77b91bb4fff0066ac0e3ef16c069b28d8c0f612d249be299758ca8d2ed769001e06cc2ebb2906";
const SIG_B64: &str =
    "UNRZd52C_GcbqOvnqcoOgRNN1IujYmGQ5ed7kbtP_wBmrA4-8WwGmyjYwPYS0km-KZdYyo0u12kAHgbMLrspBg";
const BAD_SIG_HEX: &str = "63044ed2265691c32321b21326ff6bea7d36d9cdf609bb1ae01dc395ecaf4a087e84754849902d6690eba633dbb12917a8ab848d867c402be26acea5bc152b08";
const BAD_PAYLOAD_B64: &str = "e2JhZA";
const BAD_SIG_B64: &str =
    "YwRO0iZWkcMjIbITJv9r6n022c32Cbsa4B3DleyvSgh-hHVISZAtZpDrpjPbsSkXqKuEjYZ8QCvias6lvBUrCA";

fn envelope(version: &str, encoding: &str, payload_b64: &str, sig_b64: &str) -> Vec<u8> {
    format!(
        concat!(
            r#"{{"envelopeVersion":"{v}","payload":"{p}","payloadEncoding":"{e}","#,
            r#""payloadType":"application/vnd.qorhub.witness.v1+json","signatures":[{{"alg":"ed25519-strict","keyid":"ed25519:{k}","sig":"{s}"}}]}}"#
        ),
        v = version,
        p = payload_b64,
        e = encoding,
        k = PUBKEY_HEX,
        s = sig_b64
    )
    .into_bytes()
}

// ---- frozen PAE anchor ----

#[test]
fn pae_anchor_is_frozen_130_bytes() {
    assert_eq!(WITNESS_PAYLOAD.len(), 78);
    assert_eq!(WITNESS_PTYPE.len(), 38);
    assert_eq!(pae_len(WITNESS_PTYPE, WITNESS_PAYLOAD), 130);
    let mut buf = [0u8; 130];
    let n = pae_write(WITNESS_PTYPE, WITNESS_PAYLOAD, &mut buf).unwrap();
    assert_eq!(n, 130);
    assert_eq!(
        &buf[..52],
        b"DSSEv1 38 application/vnd.qorhub.witness.v1+json 78 "
    );
    assert_eq!(&buf[52..], WITNESS_PAYLOAD);
    assert_eq!(pae_sha256(WITNESS_PTYPE, WITNESS_PAYLOAD), PAE_SHA256);
    let mut short = [0u8; 129];
    assert_eq!(
        pae_write(WITNESS_PTYPE, WITNESS_PAYLOAD, &mut short),
        Err(VerifyError::BufferTooSmall)
    );
}

// ---- JCS-v2 strict validation ----

#[test]
fn utf16_astral_keys_sort_before_bmp() {
    assert_eq!(utf16_key_cmp("\u{1F600}", "\u{FF5E}"), core::cmp::Ordering::Less);
    let sorted = "{\"a\":1,\"\u{10000}\":2,\"\u{ffff}\":3}";
    assert!(validate_v2(sorted.as_bytes()).is_ok());
    let unsorted = "{\"\u{ffff}\":1,\"\u{10000}\":2}";
    assert_eq!(
        validate_v2(unsorted.as_bytes()),
        Err(VerifyError::KeyOrderInvalid)
    );
    let mut out = [0u8; 64];
    let loose = "{ \"\u{ffff}\" : 1, \"\u{10000}\" : 2, \"a\" : 3 }";
    let n = canonicalize_v2_into(loose.as_bytes(), &mut out).unwrap();
    assert_eq!(&out[..n], "{\"a\":3,\"\u{10000}\":2,\"\u{ffff}\":1}".as_bytes());
}

#[test]
fn duplicate_keys_rejected_including_escaped() {
    assert_eq!(validate_v2(br#"{"a":1,"a":2}"#), Err(VerifyError::DuplicateKey));
    assert_eq!(validate_v2(br#"{"a":1,"a":2}"#), Err(VerifyError::DuplicateKey));
    assert_eq!(
        validate_v2(br#"{"a":1,"\u0061":2}"#),
        Err(VerifyError::DuplicateKey)
    );
    let mut out = [0u8; 32];
    assert_eq!(
        canonicalize_v2_into(br#"{"b":1,"b":2}"#, &mut out),
        Err(VerifyError::DuplicateKey)
    );
}

#[test]
fn whitespace_bom_cr_rejected() {
    assert_eq!(validate_v2(br#"{"a":1} "#), Err(VerifyError::NonCanonicalBytes));
    assert_eq!(validate_v2(br#" {"a":1}"#), Err(VerifyError::NonCanonicalBytes));
    assert_eq!(validate_v2(br#"{"a" :1}"#), Err(VerifyError::NonCanonicalBytes));
    assert_eq!(validate_v2(b"\xef\xbb\xbf{\"a\":1}"), Err(VerifyError::BomForbidden));
    assert_eq!(validate_v2(b"{\"a\":1}\r"), Err(VerifyError::CrForbidden));
    // canonicalizer accepts loose whitespace input and emits canonical bytes
    let mut out = [0u8; 32];
    let n = canonicalize_v2_into(b"{ \"a\" : [ 1, 2 ] }\n", &mut out).unwrap();
    assert_eq!(&out[..n], br#"{"a":[1,2]}"#);
}

#[test]
fn number_rules_exact() {
    assert_eq!(validate_v2(br#"{"a":1.0}"#), Err(VerifyError::FloatForbidden));
    assert_eq!(validate_v2(br#"{"a":1e2}"#), Err(VerifyError::FloatForbidden));
    assert_eq!(validate_v2(br#"{"a":-0}"#), Err(VerifyError::NegativeZeroForbidden));
    assert_eq!(validate_v2(br#"{"a":NaN}"#), Err(VerifyError::NanOrInfinityForbidden));
    assert_eq!(validate_v2(br#"{"a":-Infinity}"#), Err(VerifyError::NanOrInfinityForbidden));
    assert!(validate_v2(br#"{"n":9007199254740991}"#).is_ok());
    assert!(validate_v2(br#"{"n":-9007199254740991}"#).is_ok());
    assert_eq!(validate_v2(br#"{"n":9007199254740992}"#), Err(VerifyError::IntOutOfRange));
    assert_eq!(validate_v2(br#"{"n":-9007199254740992}"#), Err(VerifyError::IntOutOfRange));
    assert_eq!(validate_v2(br#"{"n":10000000000000000}"#), Err(VerifyError::IntOutOfRange));
}

#[test]
fn surrogates_controls_and_utf8_rejected() {
    assert_eq!(validate_v2(br#"{"a":"\uD800"}"#), Err(VerifyError::JsonParseError));
    assert_eq!(validate_v2(br#"{"a":"\uDC00"}"#), Err(VerifyError::JsonParseError));
    assert_eq!(validate_v2(br#"{"a":"\uD800x"}"#), Err(VerifyError::JsonParseError));
    assert_eq!(validate_v2(b"{\"a\":\"\x01\"}"), Err(VerifyError::JsonParseError));
    assert_eq!(validate_v2(b"{\"a\":\"\xff\"}"), Err(VerifyError::JsonParseError));
    assert!(validate_v2(br#"{"a":"\ud800\udc00"}"#).is_ok());
    // escaped astral key participates in UTF-16 sort
    let esc_unsorted = "{\"\u{ffff}\":1,\"\\ud800\\udc00\":2}";
    assert_eq!(
        validate_v2(esc_unsorted.as_bytes()),
        Err(VerifyError::KeyOrderInvalid)
    );
}

#[test]
fn canonicalize_emits_minimal_escapes() {
    let mut out = [0u8; 64];
    let n = canonicalize_v2_into(br#"{"s":"A/b\r"}"#, &mut out).unwrap();
    assert_eq!(&out[..n], br#"{"s":"A/b\r"}"#);
    let n = canonicalize_v2_into(br#"{"k":"\ud800\udc00"}"#, &mut out).unwrap();
    assert_eq!(&out[..n], "{\"k\":\"\u{10000}\"}".as_bytes());
}

#[test]
fn u64_base10_helper() {
    let mut out = [0u8; 20];
    assert_eq!(u64_to_ascii(0, &mut out), Ok(1));
    assert_eq!(&out[..1], b"0");
    assert_eq!(u64_to_ascii(9_007_199_254_740_991, &mut out), Ok(16));
    assert_eq!(&out[..16], b"9007199254740991");
    assert_eq!(u64_to_ascii(u64::MAX, &mut out), Ok(20));
    assert_eq!(&out[..20], b"18446744073709551615");
    let mut small = [0u8; 2];
    assert_eq!(u64_to_ascii(1000, &mut small), Err(VerifyError::BufferTooSmall));
}

#[test]
fn absent_distinguished_from_null() {
    let raw = br#"{"a":null,"b":1}"#;
    assert_eq!(find_field_v2(raw, "a"), Ok(FieldStatus::Null));
    assert_eq!(find_field_v2(raw, "b"), Ok(FieldStatus::Present(b"1")));
    assert_eq!(find_field_v2(raw, "c"), Ok(FieldStatus::Absent));
    assert!(matches!(
        find_field_v2(br#"{"a":{"x":1}} "#, "a"),
        Err(VerifyError::NonCanonicalBytes)
    ));
}

#[test]
fn object_member_cap() {
    let mut s = String::from("{");
    for i in 0..129 {
        if i != 0 {
            s.push(',');
        }
        s.push_str(&format!("\"k{i:03}\":0"));
    }
    s.push('}');
    let mut out = vec![0u8; s.len() + 8];
    assert_eq!(
        canonicalize_v2_into(s.as_bytes(), &mut out),
        Err(VerifyError::ObjectMemberOverflow)
    );
    assert!(validate_v2(s.as_bytes()).is_ok());
}

// ---- qor.dsse.v2 envelope pre-parse ----

#[test]
fn envelope_fields_extracted_without_payload_parse() {
    let raw = envelope("qor.dsse.v2", "base64url", PAYLOAD_B64, SIG_B64);
    let env = parse_envelope(&raw).unwrap();
    assert_eq!(env.payload_type, "application/vnd.qorhub.witness.v1+json");
    assert_eq!(env.payload_b64, PAYLOAD_B64);
    let sigs: Vec<_> = env.signature_iter().collect::<Result<_, _>>().unwrap();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].alg, "ed25519-strict");
    assert_eq!(sigs[0].keyid, format!("ed25519:{PUBKEY_HEX}"));
    assert_eq!(sigs[0].sig_b64, SIG_B64);
}

#[test]
fn envelope_version_and_encoding_fail_closed() {
    let bad_v = envelope("qor.dsse.v1", "base64url", PAYLOAD_B64, SIG_B64);
    assert_eq!(parse_envelope(&bad_v).unwrap_err(), VerifyError::EnvelopeVersionInvalid);
    let bad_e = envelope("qor.dsse.v2", "base64", PAYLOAD_B64, SIG_B64);
    assert_eq!(parse_envelope(&bad_e).unwrap_err(), VerifyError::PayloadEncodingInvalid);
    let missing_sig = br#"{"envelopeVersion":"qor.dsse.v2","payload":"e2Ei","payloadEncoding":"base64url","payloadType":"t"}"#;
    assert_eq!(parse_envelope(missing_sig).unwrap_err(), VerifyError::EnvelopeFieldMissing);
    let missing_ver = br#"{"payload":"e2Ei","payloadEncoding":"base64url","payloadType":"t","signatures":[]}"#;
    assert_eq!(parse_envelope(missing_ver).unwrap_err(), VerifyError::EnvelopeFieldMissing);
}

#[test]
fn base64url_strict_unpadded() {
    let mut out = [0u8; 128];
    let n = b64url_decode(PAYLOAD_B64.as_bytes(), &mut out).unwrap();
    assert_eq!(&out[..n], WITNESS_PAYLOAD);
    assert_eq!(b64url_decoded_len(PAYLOAD_B64.as_bytes()), Ok(78));
    assert_eq!(b64url_decoded_len(b"e2E="), Err(VerifyError::Base64UrlInvalid));
    assert_eq!(b64url_decoded_len(b"e2E+"), Err(VerifyError::Base64UrlInvalid));
    assert_eq!(b64url_decoded_len(b"e2E/bw"), Err(VerifyError::Base64UrlInvalid));
    assert_eq!(b64url_decoded_len(b"a"), Err(VerifyError::Base64UrlInvalid));
    // 'e2F' passes alphabet + length but pad bits are nonzero -> decode fails
    assert_eq!(b64url_decoded_len(b"e2F"), Ok(2));
    assert_eq!(b64url_decode(b"e2F", &mut out), Err(VerifyError::Base64UrlInvalid));
    assert_eq!(b64url_decode(b"e2I", &mut out), Ok(2));
    assert_eq!(&out[..2], b"{b");
}

#[test]
fn signature_verifies_before_payload_parse() {
    // envelope whose decoded payload is INVALID JSON but whose PAE is
    // correctly signed: signature verification must succeed first.
    let raw = envelope("qor.dsse.v2", "base64url", BAD_PAYLOAD_B64, BAD_SIG_B64);
    let env = parse_envelope(&raw).unwrap();
    let mut payload = [0u8; 16];
    let n = b64url_decode(env.payload_b64.as_bytes(), &mut payload).unwrap();
    assert_eq!(&payload[..n], b"{bad");
    let mut pae = [0u8; 64];
    let pn = pae_write(env.payload_type.as_bytes(), &payload[..n], &mut pae).unwrap();
    let mut sig = [0u8; 64];
    let sn = b64url_decode(env.signature_iter().next().unwrap().unwrap().sig_b64.as_bytes(), &mut sig)
        .unwrap();
    assert_eq!(sn, 64);
    let pubkey = hex(PUBKEY_HEX);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&pubkey);
    assert_eq!(
        verify_pae_ed25519(&pk, &pae[..pn], &sig),
        Ok(()),
        "signature must verify on PAE bytes before payload JSON parse"
    );
    // only now is the payload parsed — and it correctly fails.
    assert_eq!(validate_v2(&payload[..n]), Err(VerifyError::JsonParseError));
}

#[test]
fn real_witness_signature_verifies() {
    let raw = envelope("qor.dsse.v2", "base64url", PAYLOAD_B64, SIG_B64);
    let env = parse_envelope(&raw).unwrap();
    let mut payload = [0u8; 128];
    let n = b64url_decode(env.payload_b64.as_bytes(), &mut payload).unwrap();
    assert_eq!(&payload[..n], WITNESS_PAYLOAD);
    let mut pae = [0u8; 130];
    let pn = pae_write(env.payload_type.as_bytes(), &payload[..n], &mut pae).unwrap();
    assert_eq!(pn, 130);
    let pubkey = hex(PUBKEY_HEX);
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&pubkey);
    let sigv = hex(SIG_HEX);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sigv);
    assert_eq!(verify_pae_ed25519(&pk, &pae[..pn], &sig), Ok(()));
    let mut bad = sig;
    bad[0] ^= 1;
    assert_eq!(verify_pae_ed25519(&pk, &pae[..pn], &bad), Err(VerifyError::BadSignature));
    let badsig = hex(BAD_SIG_HEX);
    sig.copy_from_slice(&badsig);
    assert_eq!(verify_pae_ed25519(&pk, &pae[..pn], &sig), Err(VerifyError::BadSignature));
    // and only after verification do we parse the payload.
    assert!(validate_v2(&payload[..n]).is_ok());
}
