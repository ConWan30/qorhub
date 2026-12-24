//! Deterministic >= 10,000-iteration corpus replay for the four cargo-fuzz
//! targets (`fuzz_jcs_v2`, `fuzz_dsse_v2`, `fuzz_session_v2`, `fuzz_kel_v2`).
//!
//! `cargo-fuzz`/libFuzzer needs the AFL compiler shim and is not part of CI;
//! this test replays a deterministic corpus — golden fixtures plus seeded
//! mutations — through the same kernel entry points the targets drive, so
//! the panic/OOM/UB boundary is exercised in `cargo test` without installs.
//! A panic inside any call is counted via `catch_unwind`; the gate is zero.
use qor_verify_core::dsse_v2::{
    b64url_decode, b64url_decoded_len, pae_len, pae_sha256, pae_write, parse_envelope,
    verify_pae_ed25519,
};
use qor_verify_core::jcs_v2::{canonicalize_v2_into, find_field_v2, validate_v2};
use qor_verify_core::kel_v2::{
    detect_kel_duplicity, kel_event_digest, validate_kel_event, verify_kel_chain,
};
use qor_verify_core::session_v2::{KeyCache, SessionVerifierV2};
use qor_verify_core::AlgorithmId;
use std::panic::{catch_unwind, AssertUnwindSafe};

// Under Miri the 10,000-iteration replay is interpreted and far too slow;
// a short deterministic replay still drives every domain entry point and
// every mutation kind (the seed set is cycled by i % len). The full
// 10,000-iteration replay runs natively in the deterministic replay job.
#[cfg(not(miri))]
const ITERATIONS: usize = 10_000;
#[cfg(miri)]
const ITERATIONS: usize = 24;
/// Corpus inputs stay small so the replay is fast and bounded; fuzz-driven
/// OOM/UB findings would reproduce below this cap as well.
#[cfg(not(miri))]
const MAX_INPUT: usize = 8192;
#[cfg(miri)]
const MAX_INPUT: usize = 512;

/// xorshift64* PRNG — fixed seed, fully deterministic replay.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % (n.max(1) as u64)) as usize
    }
}

fn mutate(seed: &[u8], other: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut v = seed.to_vec();
    match rng.below(6) {
        0 => {
            let cut = rng.below(v.len() + 1);
            v.truncate(cut);
        }
        1 => {
            for _ in 0..rng.below(8) + 1 {
                if !v.is_empty() {
                    let i = rng.below(v.len());
                    v[i] ^= 1 << rng.below(8);
                }
            }
        }
        2 => {
            let at = rng.below(v.len() + 1);
            let take = rng.below(other.len().min(64) + 1);
            let src = rng.below(other.len().saturating_sub(take) + 1);
            v.splice(at..at, other[src..src + take].iter().copied());
        }
        3 => {
            v.clear();
            let n = rng.below(257);
            for _ in 0..n {
                v.push(rng.next() as u8);
            }
        }
        4 => {
            let n = [0usize, 1, 2, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256,
                     1023, 1024, 4095, 4096, 4097][rng.below(18)];
            v.resize(n, rng.next() as u8);
        }
        _ => {
            v.extend_from_slice(&[0x22, 0x5c, 0x00, 0xff, 0x7f, 0x80, 0xc2]);
        }
    }
    v.truncate(MAX_INPUT);
    v
}

const KEL_INCEPTION: &[u8] = br#"{"current_keys":[{"alg":"ed25519-strict","pub_b64u":"AAAA"}],"current_threshold":"1","event_type":"inception","next_key_digests":["sha256:0000000000000000000000000000000000000000000000000000000000000000"],"next_threshold":"1","prev_event_sha256":"0000000000000000000000000000000000000000000000000000000000000000","schema":"qorhub.kel.v2","scid":"did:webvh:test:qor","seq":0}"#;
const DSSE_ENVELOPE: &[u8] = br#"{"envelopeVersion":"qor.dsse.v2","payload":"aGk","payloadEncoding":"base64url","payloadType":"application/vnd.qorhub.session.v2+json","signatures":[]}"#;
const VERDICT_RECORD: &[u8] = br#"{"detail":"demo","honest_limits":"limits","schema":"qor.verdict.v2","verdict":"CRYPTOGRAPHIC_CHAIN_VALID_UNANCHORED"}"#;
const GENERIC_JSON: &[u8] = br#"{"a":[1,2,3],"b":{"c":"x","d":[true,false,null]},"n":-12.5e3,"s":"\u00e9"}"#;

fn seeds() -> Vec<Vec<u8>> {
    #[cfg_attr(miri, allow(unused_mut))]
    let mut out = vec![
        KEL_INCEPTION.to_vec(),
        DSSE_ENVELOPE.to_vec(),
        VERDICT_RECORD.to_vec(),
        GENERIC_JSON.to_vec(),
        Vec::new(),
        vec![0xef, 0xbb, 0xbf, 0x7b, 0x7d],
        vec![0xff, 0xfe, 0x7b, 0x22, 0x61, 0x22, 0x3a, 0x31, 0x7d],
        b"[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]".to_vec(),
        b"{\"schema\":\"qor.session.v2\",\"hop\":64,\"first_hop\":0,\"closed\":true,\"seal_root\":\"00\",\"prev_seal_root\":\"00\",\"sig\":\"00\"}".to_vec(),
    ];
    // Golden session fixture produced by the pinned signer example: fold in
    // each seal record and the outer document as corpus seeds. Skipped under
    // Miri where the 9 inline golden seeds already cover every domain and
    // mutation kind without scanning the 27 KB session file in the interpreter.
    #[cfg(not(miri))]
    {
        let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/check/samples/v2/session-128.json");
        if let Ok(text) = std::fs::read_to_string(fixture) {
            out.push(text.clone().into_bytes());
            if let Ok(doc) = serde_json_lite(&text) {
                out.push(doc);
            }
        }
    }
    out
}

/// Extract each `seals[]` record blob as an independent seed (naive split on
/// the `{"closed"` object markers — deterministic and adequate for corpus).
#[cfg(not(miri))]
fn serde_json_lite(text: &str) -> Result<Vec<u8>, ()> {
    let start = text.find("\"seals\":[").ok_or(())? + 9;
    let rest = &text[start..];
    let mut out = Vec::new();
    let mut depth = 0i32;
    for (i, c) in rest.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    out.extend_from_slice(&rest.as_bytes()[..=i]);
                    out.extend_from_slice(b"\n");
                }
            }
            ']' if depth == 0 => break,
            _ => {}
        }
    }
    if out.is_empty() { Err(()) } else { Ok(out) }
}

fn jcs_v2_run(data: &[u8]) -> Result<(), ()> {
    catch_unwind(AssertUnwindSafe(|| {
        let _ = validate_v2(data);
        let mut out = vec![0u8; data.len().saturating_mul(2).saturating_add(128)];
        if let Ok(n) = canonicalize_v2_into(data, &mut out) {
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
    }))
    .map_err(|_| ())
}

fn dsse_v2_run(data: &[u8]) -> Result<(), ()> {
    catch_unwind(AssertUnwindSafe(|| {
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
        let (ptype, payload) = data.split_at(data.len() / 2);
        let mut pae = vec![0u8; pae_len(ptype, payload)];
        if let Ok(n) = pae_write(ptype, payload, &mut pae) {
            debug_assert_eq!(n, pae.len());
            let _ = pae_sha256(ptype, payload);
        }
        if data.len() >= 96 {
            let pk: &[u8; 32] = data[..32].try_into().unwrap_or(&[0u8; 32]);
            let sig: &[u8; 64] = data[32..96].try_into().unwrap_or(&[0u8; 64]);
            let _ = verify_pae_ed25519(pk, &data[96..], sig);
        }
    }))
    .map_err(|_| ())
}

fn session_v2_run(data: &[u8]) -> Result<(), ()> {
    catch_unwind(AssertUnwindSafe(|| {
        let mut v = SessionVerifierV2::new();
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
            let mut cache = KeyCache::new();
            let _ = cache.get_or_expand(alg, keyid, data);
            let _ = cache.get_or_expand(alg, "qorkey:sha256:ffff", data);
        }
        let _ = v.merkle_root();
        let _ = v.seal_due(data.first() == Some(&1));
    }))
    .map_err(|_| ())
}

fn kel_v2_run(data: &[u8]) -> Result<(), ()> {
    catch_unwind(AssertUnwindSafe(|| {
        let mut canon = vec![0u8; data.len() + 256];
        if validate_kel_event(data, &mut canon).is_ok() {
            let _ = kel_event_digest(data, &mut canon);
        }
        let _ = verify_kel_chain(&[data]);
        let _ = verify_kel_chain(&[data, data]);
        let _ = detect_kel_duplicity(&[data, data]);
        if data.len() > 4 {
            let mid = data.len() / 2;
            let mut rotated = data[mid..].to_vec();
            rotated.extend_from_slice(&data[..mid]);
            let _ = verify_kel_chain(&[data, &rotated]);
            let _ = detect_kel_duplicity(&[data, &rotated]);
        }
    }))
    .map_err(|_| ())
}

#[test]
fn corpus_replay_10k_zero_panics() {
    let seed_set = seeds();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut panics = 0usize;
    let mut oks = [0usize; 4];
    for i in 0..ITERATIONS {
        let seed = &seed_set[i % seed_set.len()];
        let other = &seed_set[rng.below(seed_set.len())];
        let input = mutate(seed, other, &mut rng);
        panics += jcs_v2_run(&input).is_err() as usize;
        panics += dsse_v2_run(&input).is_err() as usize;
        panics += session_v2_run(&input).is_err() as usize;
        panics += kel_v2_run(&input).is_err() as usize;
        oks[0] += validate_v2(&input).is_ok() as usize;
        oks[1] += parse_envelope(&input).is_ok() as usize;
        let mut canon = vec![0u8; input.len() + 256];
        oks[2] += validate_kel_event(&input, &mut canon).is_ok() as usize;
        oks[3] += catch_unwind(AssertUnwindSafe(|| {
            SessionVerifierV2::new().add_hop_digest(&[0u8; 32])
        }))
        .map(|r| r.is_ok())
        .unwrap_or(false) as usize;
    }
    assert_eq!(panics, 0, "{panics} panics across {ITERATIONS} replay iterations");
    eprintln!(
        "fuzz_corpus_replay: {ITERATIONS} iterations x 4 domains, panics=0, \
         accepted jcs={} dsse={} kel={} hops={}",
        oks[0], oks[1], oks[2], oks[3]
    );
}
