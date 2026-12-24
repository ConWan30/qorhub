//! Deterministic regenerator for `showcase/qortrio/fixtures/*`.
//!
//! Everything emitted is synthetic (no private match data): content
//! digests hash labelled synthetic inputs, and signing keys come from
//! fixed seeds (`ML_SEED` / `ED_SEED` / `V1_SEED`) so the committed
//! fixtures are byte-reproducible. These are showcase-only keys —
//! never production material.
//!
//! Usage: `cargo run -p qor-trio-showcase --example gen_fixtures`
//! Writes files (LF endings) under `../../showcase/qortrio/fixtures/`
//! relative to the crate and prints one line per file.

use std::path::PathBuf;

use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use qor_trio_showcase::*;
use qor_verify_core::jcs::{canonicalize, parse_strict, Value};
use qor_verify_core::session_v2::SESSION_PAYLOAD_TYPE;
use qor_verify_core::{
    keyid_ascii, m_prime, pae_write, AlgorithmId, RFC10073_LABEL,
};
use sha2::{Digest, Sha256};

const ML_SEED: [u8; 32] = [0x42; 32];
const ED_SEED: [u8; 32] = [0x24; 32];

const SEGMENTS: u64 = 878;
const HID_CHUNKS: u64 = 640;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn digest64(label: &str) -> String {
    hex(&Sha256::digest(label.as_bytes()))
}

fn composite_key() -> (Vec<u8>, String) {
    let (ml_pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&ML_SEED);
    let ed_pk = SigningKey::from_bytes(&ED_SEED).verifying_key().to_bytes();
    let mut pk = ml_pk.into_bytes().to_vec();
    pk.extend_from_slice(&ed_pk);
    let mut kid = [0u8; 78];
    let kn = keyid_ascii(AlgorithmId::MlDsa65Ed25519Rfc10073, &pk, &mut kid).unwrap();
    (pk, core::str::from_utf8(&kid[..kn]).unwrap().to_string())
}

fn composite_sign(msg: &[u8]) -> Vec<u8> {
    let (_ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&ML_SEED);
    let ed_sk = SigningKey::from_bytes(&ED_SEED);
    let mut mp = [0u8; 127];
    let n = m_prime(b"", msg, &mut mp).unwrap();
    let ml_sig = ml_sk
        .try_sign_with_seed(&ML_SEED, &mp[..n], RFC10073_LABEL)
        .unwrap();
    let ed_sig = ed_sk.sign(&mp[..n]);
    let mut sig = ml_sig.to_vec();
    sig.extend_from_slice(&ed_sig.to_bytes());
    sig
}

fn segment_line(index: u64) -> Vec<u8> {
    format!(
        "{{\"content_sha256\":\"{}\",\"index\":\"{index}\",\"kind\":\"fmp4_segment\"}}",
        digest64(&format!("qorcap.synthetic.segment.{index}"))
    )
    .into_bytes()
}

fn hid_line(index: u64) -> Vec<u8> {
    format!(
        "{{\"content_sha256\":\"{}\",\"controller\":\"dualsense_edge\",\"index\":\"{index}\",\"kind\":\"hid_chunk\"}}",
        digest64(&format!("qorcap.synthetic.hid_chunk.{index}"))
    )
    .into_bytes()
}

fn main() {
    let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../showcase/qortrio/fixtures");
    std::fs::create_dir_all(&out_dir).expect("mkdir fixtures");
    let out_dir = out_dir.canonicalize().expect("fixtures dir");
    let mut wrote: Vec<String> = Vec::new();
    let mut put = |name: &str, data: &[u8]| {
        std::fs::write(out_dir.join(name), data).expect("write fixture");
        wrote.push(format!("{name} ({} bytes)", data.len()));
    };

    // --- QorCap canonical JSONL streams (Match #220105 shape) -------
    let mut manifest = Vec::new();
    let mut lines: Vec<Vec<u8>> = Vec::new();
    for i in 0..SEGMENTS {
        let l = segment_line(i);
        manifest.extend_from_slice(&l);
        manifest.push(b'\n');
        lines.push(l);
    }
    put("manifest.jsonl", &manifest);

    let mut inputs = Vec::new();
    for i in 0..HID_CHUNKS {
        let l = hid_line(i);
        inputs.extend_from_slice(&l);
        inputs.push(b'\n');
        lines.push(l);
    }
    put("inputs.jsonl", &inputs);

    // --- QorCap session seal (signed closing record) ----------------
    let refs: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
    let seal = compile_entries(&refs).expect("entries compile");
    assert_eq!(seal.hop_count, SEGMENTS + HID_CHUNKS);
    let payload = closing_seal_payload(0, seal.hop_count, true, &seal.root, None);
    let mut pae = [0u8; 4096 + 128];
    let n = pae_write(SESSION_PAYLOAD_TYPE, &payload, &mut pae).unwrap();
    let (pk, keyid) = composite_key();
    let sig = composite_sign(&pae[..n]);
    let payload_val = parse_strict(&payload).unwrap();
    let seal_doc = canonicalize(&Value::Object(vec![
        (
            "alg".to_string(),
            Value::String("mldsa65-ed25519-sha512".to_string()),
        ),
        ("keyid".to_string(), Value::String(keyid.clone())),
        ("payload".to_string(), payload_val),
        ("pk".to_string(), Value::String(hex(&pk))),
        ("sig".to_string(), Value::String(hex(&sig))),
    ]));
    put("qorcap_session_seal.json", &seal_doc);

    // --- Showcase key material (public side only) -------------------
    let key_doc = canonicalize(&Value::Object(vec![
        (
            "alg".to_string(),
            Value::String("mldsa65-ed25519-sha512".to_string()),
        ),
        ("keyid".to_string(), Value::String(keyid.clone())),
        (
            "note".to_string(),
            Value::String(
                "Synthetic showcase key material from fixed seeds; not a production key."
                    .to_string(),
            ),
        ),
        ("pk".to_string(), Value::String(hex(&pk))),
    ]));
    put("showcase_key.json", &key_doc);

    // --- QorTime hybrid stamp bound to the session root -------------
    let session_root_hex = hex(&seal.root);
    let stamp_payload = unsigned_payload_value(
        &keyid,
        &digest64("qortime.synthetic.client_nonce"),
        1_767_225_600_000,
        1518,
        &digest64("qortime.synthetic.prev_ledger"),
        Value::Object(vec![
            (
                "chunks".to_string(),
                Value::String((SEGMENTS + HID_CHUNKS).to_string()),
            ),
            (
                "hand_timeline_head".to_string(),
                Value::String(digest64("qorcap.synthetic.hand_timeline_head")),
            ),
            (
                "hand_timeline_sha256".to_string(),
                Value::String(digest64("qorcap.synthetic.hand_timeline")),
            ),
            (
                "session_merkle_root".to_string(),
                Value::String(session_root_hex.clone()),
            ),
        ]),
    );
    let u_bytes = canonicalize(&stamp_payload);
    let stamp_id = compute_stamp_id(&u_bytes).unwrap();
    let msg = signing_message(&u_bytes).unwrap();
    let stamp_sig = composite_sign(&msg);
    let anchor = anchor_ref_value(ANCHOR_RAIL_A, &stamp_id, "rekor:showcase-synthetic-entry");
    let stamp = assemble_stamp(
        &stamp_payload,
        &keyid,
        &hex(&pk),
        &hex(&stamp_sig),
        &stamp_id,
        Some(anchor),
    );
    put("hash_stamp.v2.hybrid.json", stamp.as_bytes());

    // --- QorStream C2PA BMFF hash sidecar ---------------------------
    let boxes: Vec<BmffBoxHash> = ["ftyp", "free", "moov", "moov/mvex", "moov/trak[0]", "mdat"]
        .iter()
        .map(|p| BmffBoxHash {
            path: format!("/{p}"),
            sha256_hex: digest64(&format!("qorstream.synthetic.box.{p}")),
        })
        .collect();
    let sidecar = emit_c2pa_sidecar(
        C2PA_LABEL_V3,
        &digest64("qorstream.synthetic.clip"),
        &boxes,
        &["/uuid[1]", "/moov/trak[0]/uuid[0]"],
        Some("qormoment showcase sidecar"),
        Some(1_767_225_600_000),
    );
    put("c2pa_sidecar.json", sidecar.as_bytes());

    for w in &wrote {
        println!("wrote {w}");
    }
    println!("session_merkle_root={session_root_hex}");
    println!("stamp_id={stamp_id}");
    println!("keyid={keyid}");
}
