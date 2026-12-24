#![no_main]
// C2SP tlog-checkpoint and tlog-cosignature v1.1.0 boundary: arbitrary
// bytes must never panic the note parser, base64 decoder, cosignature
// checker, or split-view detector.
use libfuzzer_sys::fuzz_target;
use qor_verify_core::anchor_v2::{
    b64_decode_strict, b64_encode, check_cosignature, check_split_view, compute_key_id,
    parse_checkpoint, verify_checkpoint_witnesses, TrustedWitness, SIG_TYPE_ED25519,
    SIG_TYPE_MLDSA44,
};

fuzz_target!(|data: &[u8]| {
    // 1. Raw cosignature body checks for Ed25519 (0x04) and ML-DSA-44 (0x06).
    let _ = check_cosignature(SIG_TYPE_ED25519, data);
    let _ = check_cosignature(SIG_TYPE_MLDSA44, data);
    if let Some((&sig_type, rest)) = data.split_first() {
        let _ = check_cosignature(sig_type, rest);
        let _ = compute_key_id("witness.example/log", sig_type, rest);
    }

    // 2. Checkpoint text parser, strict base64 round-trip, and split-view check.
    if let Ok(text) = core::str::from_utf8(data) {
        let _ = parse_checkpoint(text);

        if let Ok(decoded) = b64_decode_strict(text) {
            let reencoded = b64_encode(&decoded);
            debug_assert_eq!(reencoded, text);
        }

        let mut mid = text.len() / 2;
        while !text.is_char_boundary(mid) {
            mid -= 1;
        }
        let (a, b) = text.split_at(mid);
        let _ = check_split_view(&[a.to_string(), b.to_string()]);

        let witness = TrustedWitness {
            key_name: "witness.example/log".to_string(),
            sig_type: SIG_TYPE_ED25519,
            public_key: vec![0u8; 32],
        };
        let _ = verify_checkpoint_witnesses(text, &[witness]);
    }
});
