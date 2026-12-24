#![no_main]
// qorhub.kel.v2 boundary: event validation, digest, chain verification, and
// duplicity detection must never panic on arbitrary JSON/bytes.
use libfuzzer_sys::fuzz_target;
use qor_verify_core::kel_v2::{
    detect_kel_duplicity, kel_event_digest, validate_kel_event, verify_kel_chain,
};

fuzz_target!(|data: &[u8]| {
    let mut canon = vec![0u8; data.len().saturating_add(256)];
    if validate_kel_event(data, &mut canon).is_ok() {
        // Digest must agree on a validated event; exercise it on the raw
        // bytes and on any canonicalization produced.
        let _ = kel_event_digest(data, &mut canon);
    }
    // Chain + duplicity over the same input under different arities.
    let _ = verify_kel_chain(&[data]);
    let _ = verify_kel_chain(&[data, data]);
    let _ = detect_kel_duplicity(&[data, data]);
    // Split-input chains: arbitrary byte rotations create structurally
    // different second events from the same corpus entry.
    if data.len() > 4 {
        let mid = data.len() / 2;
        let mut rotated = data[mid..].to_vec();
        rotated.extend_from_slice(&data[..mid]);
        let _ = verify_kel_chain(&[data, &rotated]);
        let _ = detect_kel_duplicity(&[data, &rotated]);
    }
});
