#![no_main]
// DSSE-v2 envelope boundary: envelope parse, PAE framing, base64url decode,
// and Ed25519 PAE verification must never panic on arbitrary bytes.
use libfuzzer_sys::fuzz_target;
use qor_verify_core::dsse_v2::{
    b64url_decode, b64url_decoded_len, pae_len, pae_sha256, pae_write, parse_envelope,
    verify_pae_ed25519,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(env) = parse_envelope(data) {
        let _ = env.payload_type;
        if let Ok(n) = b64url_decoded_len(env.payload_b64.as_bytes()) {
            let mut buf = vec![0u8; n];
            let _ = b64url_decode(env.payload_b64.as_bytes(), &mut buf);
        }
        for sig in env.signature_iter().flatten() {
            let _ = sig.keyid;
            let _ = sig.sig_b64;
        }
    }
    // PAE round-trip framing on arbitrary payload/type splits.
    let split = data.len() / 2;
    let (ptype, payload) = data.split_at(split);
    let mut pae = vec![0u8; pae_len(ptype, payload)];
    if let Ok(n) = pae_write(ptype, payload, &mut pae) {
        debug_assert_eq!(n, pae.len());
        let _ = pae_sha256(ptype, payload);
    }
    // Signature verify path with material carved from the input.
    if data.len() >= 96 {
        let pk: &[u8; 32] = data[..32].try_into().unwrap_or(&[0u8; 32]);
        let sig: &[u8; 64] = data[32..96].try_into().unwrap_or(&[0u8; 64]);
        let _ = verify_pae_ed25519(pk, &data[96..], sig);
    }
});
