#![no_main]
// qor.session.v2 streaming boundary: hop ingestion and seal-record
// verification must never panic on arbitrary payloads, keys, or sigs.
use libfuzzer_sys::fuzz_target;
use qor_verify_core::session_v2::{KeyCache, SessionVerifierV2};
use qor_verify_core::AlgorithmId;

fuzz_target!(|data: &[u8]| {
    let mut v = SessionVerifierV2::new();
    // Feed hop digests derived from the input (32-byte chunks).
    for chunk in data.chunks(32).take(8) {
        if chunk.len() == 32 {
            let mut d = [0u8; 32];
            d.copy_from_slice(chunk);
            let _ = v.add_hop_digest(&d);
        }
    }
    let alg = AlgorithmId::from_u16(u16::from_be_bytes([
        *data.first().unwrap_or(&0),
        *data.get(1).unwrap_or(&0),
    ]));
    let keyid = "qorkey:sha256:0000000000000000000000000000000000000000000000000000000000000000";
    if let Some(alg) = alg {
        let _ = v.verify_seal_record(data, alg, keyid, data, data);
        let _ = v.verify_seal_record(data, alg, "bad-keyid", data, data);
    }
    let _ = v.hop_count();
    let _ = v.seal_count();
    let _ = v.merkle_root();
    let _ = v.seal_due(data.first() == Some(&1));
    // KeyCache boundary: arbitrary key material must never panic expansion.
    let mut cache = KeyCache::new();
    if let Some(alg) = alg {
        let _ = cache.get_or_expand(alg, keyid, data);
        let _ = cache.get_or_expand(alg, "qorkey:sha256:ffff", data);
    }
});
