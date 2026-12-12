use qor_verify_core::{canonicalize, parse_strict, validate_key_id, VerifyError};

fn err(input: &[u8]) -> VerifyError { parse_strict(input).unwrap_err() }

#[test]
fn duplicate_keys_top_nested_and_escaped_are_exact() {
    assert_eq!(err(br#"{"a":1,"a":2}"#), VerifyError::DuplicateKey);
    assert_eq!(err(br#"{"outer":{"x":1,"x":2}}"#), VerifyError::DuplicateKey);
    assert_eq!(err(br#"{"a":1,"\u0061":2}"#), VerifyError::DuplicateKey);
}

#[test]
fn floats_exponents_and_integer_bounds_are_exact() {
    assert_eq!(err(br#"{"a":1.0}"#), VerifyError::FloatForbidden);
    assert_eq!(err(br#"{"a":1e2}"#), VerifyError::FloatForbidden);
    assert_eq!(err(br#"{"a":-0}"#), VerifyError::NegativeZeroForbidden);
}

#[test]
fn integer_boundaries_accepted_and_outside_rejected() {
    assert!(parse_strict(br#"{"n":9007199254740991}"#).is_ok());
    assert!(parse_strict(br#"{"n":-9007199254740991}"#).is_ok());
    assert_eq!(err(br#"{"n":9007199254740992}"#), VerifyError::IntOutOfRange);
    assert_eq!(err(br#"{"n":-9007199254740992}"#), VerifyError::IntOutOfRange);
}

#[test]
fn malformed_json_surrogates_and_key_ids_are_exact() {
    assert_eq!(err(br#"{"a":"\uD800"}"#), VerifyError::JsonParseError);
    assert_eq!(err(br#"{"a":"\x"}"#), VerifyError::JsonParseError);
    assert_eq!(err(br#"{"a":01}"#), VerifyError::JsonParseError);
    assert_eq!(err(br#"{"a":1}x"#), VerifyError::JsonParseError);
    assert_eq!(err(br#"{"a":NaN}"#), VerifyError::NanOrInfinityForbidden);
    assert_eq!(err(br#"{"a":-Infinity}"#), VerifyError::NanOrInfinityForbidden);
    assert_eq!(validate_key_id("ed25519:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), Ok(()));
    assert_eq!(validate_key_id("ed25519:ABCD"), Err(VerifyError::BadKeyId));
}

#[test]
fn canonicalization_uses_utf16_key_order() {
    let value = parse_strict(br#"{"\uffff":1,"\ud800\udc00":2,"a":3,"b":4,"":0}"#).unwrap();
    let expected = "{\"\":0,\"a\":3,\"b\":4,\"\u{10000}\":2,\"\u{ffff}\":1}";
    assert_eq!(String::from_utf8(canonicalize(&value)).unwrap(), expected);
}

#[test]
fn object_depth_32_accepted_and_33_rejected() {
    fn nested(depth: usize) -> Vec<u8> {
        let mut out = vec![b'{']; out.extend_from_slice(b"\"a\":");
        for _ in 1..depth { out.extend_from_slice(b"{\"a\":"); }
        out.push(b'1');
        out.extend(vec![b'}'; depth]);
        out
    }
    assert!(parse_strict(&nested(32)).is_ok());
    assert_eq!(err(&nested(33)), VerifyError::JsonParseError);
}

#[test]
fn cr_inside_string_is_exact_cr_forbidden() {
    assert_eq!(err(b"{\"a\":\"x\ry\"}"), VerifyError::CrForbidden);
    assert_eq!(err(br#"{"a":"\udc00"}"#), VerifyError::JsonParseError);
}

#[test]
fn string_byte_boundaries_are_linear_and_exact() {
    let body = "a".repeat(65_536);
    let input = format!("{{\"s\":\"{}\"}}", body);
    assert!(parse_strict(input.as_bytes()).is_ok());
    let body = "a".repeat(65_537);
    let input = format!("{{\"s\":\"{}\"}}", body);
    assert_eq!(err(input.as_bytes()), VerifyError::JsonParseError);
}
