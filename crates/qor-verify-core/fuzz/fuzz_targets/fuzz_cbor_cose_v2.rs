#![no_main]
// CBOR/COSE boundary (RFC 9995 Hash Envelope, RFC 9942 COSE Receipt,
// SCRAPI wire CBOR decoder): arbitrary bytes must never panic.
use libfuzzer_sys::fuzz_target;
use qor_anchor::scitt_scrapi::{
    cbor_decode, cbor_encode, cbor_to_value, decode_cose_structure, validate_receipt_bytes,
};
use qor_verify_core::anchor_v2::{
    parse_anchor_doc, parse_anchor_policy, validate_cose_receipt, validate_hash_envelope,
};
use qor_verify_core::jcs::parse_strict;

fuzz_target!(|data: &[u8]| {
    // 1. Wire-level definite-length CBOR decoder and round-trip encoder.
    if let Ok((item, consumed)) = cbor_decode(data) {
        debug_assert!(consumed <= data.len());
        let mut reencoded = Vec::new();
        cbor_encode(&item, &mut reencoded);
        let _ = cbor_to_value(&item);
    }

    // 2. Wire-level COSE structure and RFC 9942 receipt byte validation.
    if let Ok(val) = decode_cose_structure(data) {
        let _ = validate_hash_envelope(&val);
        let _ = validate_cose_receipt(&val);
    }
    let _ = validate_receipt_bytes(data);

    // 3. JSON-projected COSE / anchor document and policy validation.
    if let Ok(val) = parse_strict(data) {
        let _ = validate_hash_envelope(&val);
        let _ = validate_cose_receipt(&val);
        let _ = parse_anchor_doc(&val);
        let _ = parse_anchor_policy(&val);
    }
});
