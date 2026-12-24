use qor_verify_core::{canonicalize, parse_strict, validate_key_id, Value, VerifyError};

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
    let expected = "{\"\":0,\"a\":3,\"b\":4,\"𐀀\":2,\"￿\":1}";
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
    #[cfg(not(miri))]
    {
        let body = "a".repeat(65_536);
        let input = format!("{{\"s\":\"{}\"}}", body);
        assert!(parse_strict(input.as_bytes()).is_ok());
        let body = "a".repeat(65_537);
        let input = format!("{{\"s\":\"{}\"}}", body);
        assert_eq!(err(input.as_bytes()), VerifyError::JsonParseError);
    }
    #[cfg(miri)]
    {
        // Under Miri, exercise the ASCII chunk fast-path, escape path,
        // multi-byte UTF-8 path, and control-char rejection without
        // interpreting 131 KB of string bytes. The exact 65,536/65,537
        // boundary runs natively and under ASAN.
        let body = "a".repeat(512);
        let input = format!("{{\"s\":\"{body}\"}}");
        assert!(parse_strict(input.as_bytes()).is_ok());
        let mixed = "{\"s\":\"abc\\n\\t\u{00e9}\u{10000}\\u0061\\ud800\\udc00xyz\"}";
        assert!(parse_strict(mixed.as_bytes()).is_ok());
        assert_eq!(err(b"{\"s\":\"bad\x01ctrl\"}"), VerifyError::JsonParseError);
    }
}

// ---------------------------------------------------------------------------
// T-0295: BTreeSet duplicate-key tracking + explicit object member cap
// ---------------------------------------------------------------------------

fn object_with_members(count: usize) -> String {
    let members: Vec<String> = (0..count).map(|i| format!("\"k{i}\":{i}")).collect();
    format!("{{{}}}", members.join(","))
}

#[test]
fn object_member_cap_boundary_is_exact_t0295() {
    use qor_verify_core::jcs::MAX_OBJECT_MEMBERS;
    assert_eq!(MAX_OBJECT_MEMBERS, 1024);
    let at_cap = parse_strict(object_with_members(MAX_OBJECT_MEMBERS).as_bytes())
        .expect("object with exactly MAX_OBJECT_MEMBERS members is accepted");
    match at_cap {
        Value::Object(rows) => assert_eq!(rows.len(), MAX_OBJECT_MEMBERS),
        other => panic!("expected object, got {other:?}"),
    }
    assert_eq!(
        err(object_with_members(MAX_OBJECT_MEMBERS + 1).as_bytes()),
        VerifyError::ObjectMemberOverflow
    );
    // Nested objects are capped per object, not cumulatively.
    #[cfg(not(miri))]
    let (nested_count, nested_members) = (4usize, MAX_OBJECT_MEMBERS);
    #[cfg(miri)]
    let (nested_count, nested_members) = (2usize, 16usize);
    let nested = format!(
        "{{{}}}",
        (0..nested_count)
            .map(|i| format!("\"o{i}\":{}", object_with_members(nested_members)))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(parse_strict(nested.as_bytes()).is_ok());
}

#[test]
fn duplicate_key_precedence_and_nesting_stay_exact_t0295() {
    #[cfg(not(miri))]
    use qor_verify_core::jcs::MAX_OBJECT_MEMBERS;
    #[cfg(not(miri))]
    let (dup_base, esc_base, arr_len) = (MAX_OBJECT_MEMBERS, MAX_OBJECT_MEMBERS - 1, MAX_OBJECT_MEMBERS + 1);
    #[cfg(miri)]
    let (dup_base, esc_base, arr_len) = (32usize, 16usize, 32usize);
    // A duplicate that is also the (cap + 1)th member still reports
    // DuplicateKey: duplicate detection precedes the member cap.
    let mut over = object_with_members(dup_base);
    over.pop();
    over.push_str(",\"k0\":7}");
    assert_eq!(err(over.as_bytes()), VerifyError::DuplicateKey);
    // Escaped duplicate after many distinct members.
    let mut many = object_with_members(esc_base);
    many.pop();
    many.push_str(",\"\\u006b5\":1}");
    assert_eq!(err(many.as_bytes()), VerifyError::DuplicateKey);
    // Sibling objects have independent key sets.
    assert!(parse_strict(br#"{"a":{"x":1},"b":{"x":2},"c":[{"x":3},{"x":4}]}"#).is_ok());
    // Arrays are not subject to the object member cap.
    let array = format!("[{}]", vec!["1"; arr_len].join(","));
    assert!(parse_strict(array.as_bytes()).is_ok());
}

#[test]
fn many_member_duplicate_scan_completes_t0295() {
    #[cfg(not(miri))]
    use qor_verify_core::jcs::MAX_OBJECT_MEMBERS;
    #[cfg(not(miri))]
    let count = MAX_OBJECT_MEMBERS;
    #[cfg(miri)]
    let count = 32usize;
    // Large adversarial objects (all distinct, and a late duplicate)
    // must be decided deterministically; no wall-clock assertion so the
    // test stays Miri-safe and flake-free.
    let distinct = object_with_members(count);
    assert!(parse_strict(distinct.as_bytes()).is_ok());
    let mut late_dup = object_with_members(count);
    late_dup.pop();
    late_dup.push_str(&format!(",\"k{}\":0}}", count - 1));
    assert_eq!(err(late_dup.as_bytes()), VerifyError::DuplicateKey);
    #[cfg(not(miri))]
    {
        let mut too_many = object_with_members(MAX_OBJECT_MEMBERS);
        too_many.pop();
        too_many.push_str(",\"fresh\":0,\"fresh2\":0}");
        assert_eq!(err(too_many.as_bytes()), VerifyError::ObjectMemberOverflow);
    }
}
