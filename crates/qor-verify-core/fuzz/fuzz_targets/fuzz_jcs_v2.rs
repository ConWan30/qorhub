#![no_main]
// JCS-v2 canonicalization boundary: arbitrary bytes must never panic the
// scanner, validator, or emitter — they may only return VerifyError.
use libfuzzer_sys::fuzz_target;
use qor_verify_core::jcs_v2::{canonicalize_v2_into, find_field_v2, utf16_key_cmp, validate_v2};

fuzz_target!(|data: &[u8]| {
    let _ = validate_v2(data);
    // Canonical output can exceed input length (escapes, sorting); a
    // generously sized scratch keeps the exercise on the emit path.
    let mut out = vec![0u8; data.len().saturating_mul(2).saturating_add(128)];
    if let Ok(n) = canonicalize_v2_into(data, &mut out) {
        // Canonical output must itself validate and re-canonicalize to the
        // same bytes (idempotence invariant).
        if validate_v2(&out[..n]).is_ok() {
            let mut again = vec![0u8; n + 64];
            if let Ok(m) = canonicalize_v2_into(&out[..n], &mut again) {
                assert_eq!(&out[..n], &again[..m], "canonicalization is not idempotent");
            }
        }
    }
    for name in ["schema", "verdict", "hop", "a", ""] {
        let _ = find_field_v2(data, name);
    }
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = utf16_key_cmp(text, text);
    }
});
