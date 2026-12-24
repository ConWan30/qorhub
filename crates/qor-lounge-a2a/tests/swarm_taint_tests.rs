//! §5.2 tests — witness-signed `qor.swarm_taint.v1` vectors: real
//! `qor.dsse.v2` envelope verification, identity-bound ingest,
//! lattice join, and quarantine.
//!
//! `mod fixture` below is the shared real-key fixture block — an
//! identical copy lives in each test file so every suite stands alone
//! inside the ticket's three-file test scope.

mod fixture {
    //! Shared fixture builders + real-kernel signing helpers.
    //! Negative fixtures are built through the same writer paths as
    //! positive ones — never hand-truncated blobs.
    #![allow(dead_code)]

    use ed25519_dalek::Signer as _;
    use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
    use fips204::ml_dsa_65;
    use qor_lounge_a2a::*;
    use qor_verify_core::dsse_v2::{pae_len, pae_write};
    use qor_verify_core::{
        canonicalize, keyid_ascii, m_prime, parse_strict, AlgorithmId, Value,
        RFC10073_LABEL,
    };

    pub fn b64url_encode(data: &[u8]) -> String {

        const A: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(data.len() * 4 / 3 + 3);
        let (chunks, rem) = data.as_chunks::<3>();
        for c in chunks {
            let v = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | c[2] as u32;
            out.push(A[(v >> 18) as usize & 63] as char);
            out.push(A[(v >> 12) as usize & 63] as char);
            out.push(A[(v >> 6) as usize & 63] as char);
            out.push(A[v as usize & 63] as char);
        }
        match rem {
            [a] => {
                let v = (*a as u32) << 16;
                out.push(A[(v >> 18) as usize & 63] as char);
                out.push(A[(v >> 12) as usize & 63] as char);
            }
            [a, b] => {
                let v = ((*a as u32) << 16) | ((*b as u32) << 8);
                out.push(A[(v >> 18) as usize & 63] as char);
                out.push(A[(v >> 12) as usize & 63] as char);
                out.push(A[(v >> 6) as usize & 63] as char);
            }
            _ => {}
        }
        out
    }


    pub fn s(v: &str) -> Value {
        Value::String(v.to_string())
    }

    // -----------------------------------------------------------------------
    // Signing helpers (fixture writers — the same construction the kernel
    // checks)
    // -----------------------------------------------------------------------

    pub struct EdKey {
        pub sk: ed25519_dalek::SigningKey,
        pub pk: Vec<u8>,
        pub keyid: String,
    }

    pub fn ed_key(seed: u8) -> EdKey {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let pk = sk.verifying_key().to_bytes().to_vec();
        let mut buf = [0u8; 96];
        let n = keyid_ascii(AlgorithmId::Ed25519Strict, &pk, &mut buf).unwrap();
        EdKey { sk, pk, keyid: String::from_utf8(buf[..n].to_vec()).unwrap() }
    }

    #[derive(Clone)]
    pub struct CompositeKey {
        sig_seed: [u8; 32],
        ml_sk: std::sync::Arc<ml_dsa_65::PrivateKey>,
        ed_sk: ed25519_dalek::SigningKey,
        pub pk: Vec<u8>,
        pub keyid: String,
    }

    pub fn composite_key(seed: u8) -> CompositeKey {
        static CACHE: std::sync::OnceLock<
            std::sync::Mutex<std::collections::BTreeMap<u8, CompositeKey>>,
        > = std::sync::OnceLock::new();
        let mut map = CACHE
            .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
            .lock()
            .expect("composite key cache lock");
        if let Some(existing) = map.get(&seed) {
            return existing.clone();
        }
        let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[seed ^ 0xAA; 32]);
        let mut pk = ml_pk.into_bytes().to_vec();
        pk.extend_from_slice(&ed_sk.verifying_key().to_bytes());
        let mut buf = [0u8; 96];
        let n = keyid_ascii(AlgorithmId::MlDsa65Ed25519Rfc10073, &pk, &mut buf).unwrap();
        let key = CompositeKey {
            sig_seed: [seed; 32],
            ml_sk: std::sync::Arc::new(ml_sk),
            ed_sk,
            pk,
            keyid: String::from_utf8(buf[..n].to_vec()).unwrap(),
        };
        map.insert(seed, key.clone());
        key
    }

    impl CompositeKey {
        pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
            static SIG_CACHE: std::sync::OnceLock<
                std::sync::Mutex<std::collections::BTreeMap<([u8; 32], Vec<u8>), Vec<u8>>>,
            > = std::sync::OnceLock::new();
            let key = (self.sig_seed, msg.to_vec());
            if let Some(cached) = SIG_CACHE
                .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
                .lock()
                .expect("composite sig cache lock")
                .get(&key)
            {
                return cached.clone();
            }
            let mut mp = [0u8; 256];
            let n = m_prime(b"", msg, &mut mp).unwrap();
            let ml_sig =
                self.ml_sk.try_sign_with_seed(&self.sig_seed, &mp[..n], RFC10073_LABEL).unwrap();
            let ed_sig = self.ed_sk.sign(&mp[..n]).to_bytes();
            let mut out = ml_sig.to_vec();
            out.extend_from_slice(&ed_sig);
            SIG_CACHE
                .get()
                .expect("composite sig cache init")
                .lock()
                .expect("composite sig cache lock")
                .insert(key, out.clone());
            out
        }
    }

    /// Build a canonical `qor.dsse.v2` envelope over `payload` signed by
    /// every `(alg, keyid, sig)` tuple.
    pub fn dsse_envelope(
        payload_type: &[u8],
        payload: &[u8],
        sigs: &[(String, String, Vec<u8>)],
    ) -> String {
        let payload_b64u = b64url_encode(payload);
        let sig_json: Vec<String> = sigs
            .iter()
            .map(|(alg, keyid, sig)| {
                format!(
                    "{{\"alg\":\"{alg}\",\"keyid\":\"{keyid}\",\"sig\":\"{}\"}}",
                    b64url_encode(sig)
                )
            })
            .collect();
        format!(
            "{{\"envelopeVersion\":\"qor.dsse.v2\",\"payload\":\"{payload_b64u}\",\"payloadEncoding\":\"base64url\",\"payloadType\":\"{}\",\"signatures\":[{}]}}",
            core::str::from_utf8(payload_type).unwrap(),
            sig_json.join(",")
        )
    }

    /// Sign `payload` (as the PAE message) with `key`; returns
    /// `(alg, keyid, sig)`.
    pub fn ed_sig(payload_type: &[u8], payload: &[u8], key: &EdKey) -> (String, String, Vec<u8>) {
        let mut pae = vec![0u8; pae_len(payload_type, payload)];
        let n = pae_write(payload_type, payload, &mut pae).unwrap();
        let sig = key.sk.sign(&pae[..n]).to_bytes().to_vec();
        ("ed25519-strict".into(), key.keyid.clone(), sig)
    }

    pub fn composite_sig(
        payload_type: &[u8],
        payload: &[u8],
        key: &CompositeKey,
    ) -> (String, String, Vec<u8>) {
        let mut pae = vec![0u8; pae_len(payload_type, payload)];
        let n = pae_write(payload_type, payload, &mut pae).unwrap();
        let sig = key.sign(&pae[..n]);
        ("mldsa65-ed25519-sha512".into(), key.keyid.clone(), sig)
    }

    pub fn ring_of(pairs: &[(&String, AlgorithmId, &[u8])]) -> KeyRing {
        pairs
            .iter()
            .map(|(k, a, pk)| {
                (
                    (*k).clone(),
                    PinnedKey { alg: *a, public_key: pk.to_vec() },
                )
            })
            .collect()
    }


    // -----------------------------------------------------------------------
    // Fixture policy + seat records
    // -----------------------------------------------------------------------

    pub fn policy() -> Value {
        parse_strict(
            br#"{"extension_uri":"https://qorhub.dev/a2a/extensions/qorlounge-governance/v1","high_risk_path_globs":["**/*.keys","ci/**","x/**/key-registry.json"],"required_roles":["BUILDER","WITNESS","REVIEWER"],"schema":"qor.sod_policy.v1","seats":[{"controller_did":"did:io:builder01","key_ids":["key-builder-1"],"role":"BUILDER","root_controllers":[{"id":"ioid-builder-01","kind":"ioID"}]},{"controller_did":"did:io:witness01","key_ids":["key-witness-1"],"role":"WITNESS","root_controllers":[{"id":"tpm-ek-witness-01","kind":"TPM_EK"}]},{"controller_did":"did:io:reviewer02","key_ids":["key-reviewer-1"],"role":"REVIEWER","root_controllers":[{"id":"keri-kel-rev-01","kind":"KERI_KEL"}]}],"version":"1.0","x402_autonomous_spend_limit":{"asset":"USD","max_per_call_atomic":"1000","max_session_atomic":"5000","network":"iotex"}}"#,
        )
        .unwrap()
    }

    /// `policy()` with each named seat's `key_ids` replaced by the real
    /// signer keyids — the authorization list the signed commit gate
    /// binds verified signers against.
    pub fn policy_with_keyids(assignments: &[(&str, Vec<String>)]) -> Value {
        let mut p = policy();
        if let Value::Object(rows) = &mut p {
            for (k, v) in rows.iter_mut() {
                if k == "seats" {
                    if let Value::Array(seats) = v {
                        for seat in seats.iter_mut() {
                            if let Value::Object(srows) = seat {
                                let role = srows
                                    .iter()
                                    .find(|(k, _)| k == "role")
                                    .and_then(|(_, v)| v.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                for (r, ids) in assignments {
                                    if *r == role {
                                        for (k2, v2) in srows.iter_mut() {
                                            if k2 == "key_ids" {
                                                *v2 = Value::Array(
                                                    ids.iter().map(|i| s(i)).collect(),
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        p
    }

    pub const ARTIFACT: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    pub fn seat_record(role: &str, did: &str, root_kind: &str, root_id: &str) -> Value {
        Value::Object(vec![
            ("version".into(), s("1.0")),
            ("role".into(), s(role)),
            ("controller_did".into(), s(did)),
            (
                "root_controller".into(),
                Value::Object(vec![
                    ("kind".into(), s(root_kind)),
                    ("id".into(), s(root_id)),
                ]),
            ),
            ("artifact_sha256".into(), s(ARTIFACT)),
            ("governance_sig_dsse".into(), s("placeholder")),
        ])
    }

    /// Sign a seat record in place: payload = canonical record minus the
    /// `governance_sig_dsse` member (exactly what `verify_governance_sig`
    /// re-derives).
    pub fn sign_record(
        record: &mut Value,
        payload_type: &[u8],
        sigs: &[(String, String, Vec<u8>)],
    ) {
        let mut body = record.clone();
        if let Value::Object(rows) = &mut body {
            rows.retain(|(k, _)| k != "governance_sig_dsse");
        }
        let payload = canonicalize(&body);
        let env = dsse_envelope(payload_type, &payload, sigs);
        if let Value::Object(rows) = record {
            for (k, v) in rows.iter_mut() {
                if k == "governance_sig_dsse" {
                    *v = s(&b64url_encode(env.as_bytes()));
                }
            }
        }
    }

    pub fn committee() -> Vec<Value> {
        vec![
            seat_record("BUILDER", "did:io:builder01", "ioID", "ioid-builder-01"),
            seat_record("WITNESS", "did:io:witness01", "TPM_EK", "tpm-ek-witness-01"),
            seat_record("REVIEWER", "did:io:reviewer02", "KERI_KEL", "keri-kel-rev-01"),
        ]
    }

    // -----------------------------------------------------------------------
    // qor.swarm_taint.v1 fixtures
    // -----------------------------------------------------------------------

    pub fn taint_vector(
        tier: &str,
        readers: &[&str],
        hop: i64,
        witness_did: &str,
        witness_key_id: &str,
    ) -> Value {
        let readers_v: Vec<String> = readers.iter().map(|r| r.to_string()).collect();
        Value::Object(vec![
            ("schema".into(), s("qor.swarm_taint.v1")),
            ("max_tier".into(), s(tier)),
            (
                "taint_merkle_root".into(),
                s("a347e48adc4a96f8e2808e08e99f5ff48cf1237473e116358a4f5c16d7ae881f"),
            ),
            (
                "reader_acl_digest".into(),
                s(&swarm_taint::reader_acl_digest(&readers_v)),
            ),
            (
                "allowed_readers".into(),
                Value::Array(readers.iter().map(|r| s(r)).collect()),
            ),
            ("hop_depth".into(), Value::Int(hop)),
            ("upstream_witness_receipt_sha256".into(), Value::Null),
            ("witness_did".into(), s(witness_did)),
            ("witness_key_id".into(), s(witness_key_id)),
            ("witness_sig_dsse".into(), s("placeholder")),
        ])
    }

    /// Witness-sign a taint vector: payload = canonical vector minus
    /// `witness_sig_dsse` (mirrors `verify_witness_signature`).
    pub fn sign_taint(v: &mut Value, sigs: &[(String, String, Vec<u8>)]) {
        let mut body = v.clone();
        if let Value::Object(rows) = &mut body {
            rows.retain(|(k, _)| k != "witness_sig_dsse");
        }
        let payload = canonicalize(&body);
        let env = dsse_envelope(SWARM_TAINT_PAYLOAD_TYPE, &payload, sigs);
        if let Value::Object(rows) = v {
            for (k, x) in rows.iter_mut() {
                if k == "witness_sig_dsse" {
                    *x = s(&b64url_encode(env.as_bytes()));
                }
            }
        }
    }


    pub fn canonical_body(record: &Value) -> Vec<u8> {
        let mut body = record.clone();
        if let Value::Object(rows) = &mut body {
            rows.retain(|(k, _)| k != "governance_sig_dsse" && k != "witness_sig_dsse");
        }
        canonicalize(&body)
    }

    pub fn taint_body(v: &Value) -> Vec<u8> {
        let mut body = v.clone();
        if let Value::Object(rows) = &mut body {
            rows.retain(|(k, _)| k != "witness_sig_dsse");
        }
        canonicalize(&body)
    }

    pub fn agent_card() -> Value {
        qor_verify_core::parse_strict(
            br#"{"capabilities":{"extensions":[{"required":true,"uri":"https://qorhub.dev/a2a/extensions/qorlounge-governance/v1"}],"streaming":true},"name":"qor-agent-01","signatures":[],"url":"a2a://qor-agent-01"}"#,
        )
        .unwrap()
    }

    pub fn card_payload_b64(card: &Value) -> String {
        b64url_encode(&agent_card::canonical_card_bytes(card).unwrap())
    }

    /// Two-event KEL (inception + rotation) binding `alg`/`pub_b64u` at head.
    pub fn kel_chain(alg: &str, pk_b64u: &str) -> Vec<Vec<u8>> {
        let next_digest = "sha256:".to_string() + &"0".repeat(64);
        let inc = format!(
            "{{\"current_keys\":[{{\"alg\":\"{alg}\",\"pub_b64u\":\"placeholder\"}}],\"current_threshold\":\"1\",\"event_type\":\"inception\",\"next_key_digests\":[\"{next_digest}\"],\"next_threshold\":\"1\",\"prev_event_sha256\":\"{}\",\"schema\":\"qorhub.kel.v2\",\"scid\":\"did:webvh:agent:qor01\",\"seq\":0}}",
            "0".repeat(64)
        );
        let inc_digest = qor_verify_core::sha256_hex(
            &canonicalize(&qor_verify_core::parse_strict(inc.as_bytes()).unwrap()),
        );
        let rot = format!(
            "{{\"current_keys\":[{{\"alg\":\"{alg}\",\"pub_b64u\":\"{pk_b64u}\"}}],\"current_threshold\":\"1\",\"event_type\":\"rotation\",\"next_key_digests\":[\"{next_digest}\"],\"next_threshold\":\"1\",\"prev_event_sha256\":\"{inc_digest}\",\"schema\":\"qorhub.kel.v2\",\"scid\":\"did:webvh:agent:qor01\",\"seq\":1}}"
        );
        vec![inc.into_bytes(), rot.into_bytes()]
    }
}

use fixture::*;
use qor_lounge_a2a::swarm_taint::WitnessPin;
use qor_lounge_a2a::*;
use qor_verify_core::{AlgorithmId, Value};
use std::collections::BTreeMap;

/// Two pinned witnesses: `wkey-1`/`did:io:witness-a` → `kA`,
/// `wkey-2`/`did:io:witness-b` → `kB`.
fn two_witnesses() -> (CompositeKey, CompositeKey, BTreeMap<String, WitnessPin>) {
    let ka = composite_key(0x51);
    let kb = composite_key(0x52);
    let mut pins: BTreeMap<String, WitnessPin> = BTreeMap::new();
    pins.insert(
        "wkey-1".into(),
        WitnessPin {
            did: "did:io:witness-a".into(),
            keyid: ka.keyid.clone(),
            key: PinnedKey {
                alg: AlgorithmId::MlDsa65Ed25519Rfc10073,
                public_key: ka.pk.clone(),
            },
        },
    );
    pins.insert(
        "wkey-2".into(),
        WitnessPin {
            did: "did:io:witness-b".into(),
            keyid: kb.keyid.clone(),
            key: PinnedKey {
                alg: AlgorithmId::MlDsa65Ed25519Rfc10073,
                public_key: kb.pk.clone(),
            },
        },
    );
    (ka, kb, pins)
}

fn signed_local() -> Value {
    let wit = composite_key(0x51);
    let mut local =
        taint_vector("USER_DIRECT", &["agent-a", "agent-b"], 1, "did:io:witness-a", "wkey-1");
    let tsig = composite_sig(SWARM_TAINT_PAYLOAD_TYPE, &taint_body(&local), &wit);
    sign_taint(&mut local, &[tsig]);
    local
}

#[test]
fn ingest_signed_joins_on_verified_witness_sig() {
    let (ka, _kb, pins) = two_witnesses();
    let local = signed_local();
    let mut incoming =
        taint_vector("UNTRUSTED_EXTERNAL", &["agent-b"], 2, "did:io:witness-a", "wkey-1");
    let tsig = composite_sig(SWARM_TAINT_PAYLOAD_TYPE, &taint_body(&incoming), &ka);
    sign_taint(&mut incoming, &[tsig]);
    let out = swarm_taint::ingest_signed(&local, Some(&incoming), &pins)
        .expect("verified witness vector joins");
    assert_eq!(out.disposition, "JOINED");
    assert_eq!(
        out.taint.get("max_tier").and_then(Value::as_str),
        Some("UNTRUSTED_EXTERNAL")
    );
    assert_eq!(out.taint.get("hop_depth").and_then(Value::as_int), Some(3));
}

#[test]
fn ingest_signed_quarantines_bad_witness_sig() {
    let (_ka, _kb, pins) = two_witnesses();
    let stranger = composite_key(0x53);
    let local = signed_local();
    let mut incoming =
        taint_vector("UNTRUSTED_EXTERNAL", &["agent-b"], 2, "did:io:witness-a", "wkey-1");
    // Envelope keyid resolves to no pinned witness key -> quarantine.
    let wrong = composite_sig(SWARM_TAINT_PAYLOAD_TYPE, &taint_body(&incoming), &stranger);
    let env = dsse_envelope(
        SWARM_TAINT_PAYLOAD_TYPE,
        &taint_body(&incoming),
        &[("mldsa65-ed25519-sha512".to_string(), stranger.keyid.clone(), wrong.2)],
    );
    if let Value::Object(rows) = &mut incoming {
        for (k, x) in rows.iter_mut() {
            if k == "witness_sig_dsse" {
                *x = s(&b64url_encode(env.as_bytes()));
            }
        }
    }
    let out = swarm_taint::ingest_signed(&local, Some(&incoming), &pins)
        .expect("bad witness sig quarantines, never errors");
    assert_eq!(out.disposition, "QUARANTINED");
    assert_eq!(
        out.taint.get("max_tier").and_then(Value::as_str),
        Some("UNTRUSTED_EXTERNAL")
    );
}

#[test]
fn ingest_signed_quarantines_crossed_witness_identities() {
    // Two pinned witnesses, crossed identities: a vector claiming
    // `wkey-1`/`did:io:witness-a` but signed by witness B's key resolves
    // its label to witness A's authorized key — the envelope keyid is
    // not that key, so it quarantines. The mirror image too.
    let (ka, kb, pins) = two_witnesses();
    let local = signed_local();
    for (label, did, signer) in [
        ("wkey-1", "did:io:witness-a", &kb),
        ("wkey-2", "did:io:witness-b", &ka),
    ] {
        let mut incoming =
            taint_vector("UNTRUSTED_EXTERNAL", &["agent-b"], 2, did, label);
        let tsig = composite_sig(SWARM_TAINT_PAYLOAD_TYPE, &taint_body(&incoming), signer);
        sign_taint(&mut incoming, &[tsig]);
        let out = swarm_taint::ingest_signed(&local, Some(&incoming), &pins)
            .expect("crossed identities quarantine, never error");
        assert_eq!(
            out.disposition, "QUARANTINED",
            "{label} signed by the other witness must quarantine"
        );
        assert_eq!(
            out.taint.get("max_tier").and_then(Value::as_str),
            Some("UNTRUSTED_EXTERNAL")
        );
    }
}

#[test]
fn ingest_signed_quarantines_did_mismatch() {
    // Correct keyid and signature, but the claimed `witness_did` is not
    // the DID the pin binds to the label — label and DID resolve
    // together or not at all.
    let (ka, _kb, pins) = two_witnesses();
    let local = signed_local();
    let mut incoming =
        taint_vector("UNTRUSTED_EXTERNAL", &["agent-b"], 2, "did:io:witness-b", "wkey-1");
    let tsig = composite_sig(SWARM_TAINT_PAYLOAD_TYPE, &taint_body(&incoming), &ka);
    sign_taint(&mut incoming, &[tsig]);
    let out = swarm_taint::ingest_signed(&local, Some(&incoming), &pins)
        .expect("DID mismatch quarantines, never errors");
    assert_eq!(out.disposition, "QUARANTINED");
}

#[test]
fn joined_and_quarantined_states_are_unsigned_until_resigned() {
    // A lattice join mutates the signed body — the derived vector must
    // not carry forward a stale signature. It is marked unsigned and
    // fails downstream verification until a witness re-signs it.
    let (ka, _kb, pins) = two_witnesses();
    let local = signed_local();
    let mut incoming =
        taint_vector("UNTRUSTED_EXTERNAL", &["agent-b"], 2, "did:io:witness-a", "wkey-1");
    let tsig = composite_sig(SWARM_TAINT_PAYLOAD_TYPE, &taint_body(&incoming), &ka);
    sign_taint(&mut incoming, &[tsig]);
    let joined = swarm_taint::join_swarm_taint(&local, &incoming).unwrap();
    assert_eq!(
        joined.get("witness_sig_dsse").and_then(Value::as_str),
        Some(swarm_taint::UNSIGNED_DERIVED)
    );
    // Downstream verification rejects the derived vector.
    let ring = ring_of(&[(
        &ka.keyid,
        AlgorithmId::MlDsa65Ed25519Rfc10073,
        &ka.pk,
    )]);
    let e = swarm_taint::verify_witness_signature(&joined, &ring).unwrap_err();
    assert_eq!(e.code, REJECT_SWARM_TAINT);
    // And signed ingest quarantines it like any unsigned vector.
    let out = swarm_taint::ingest_signed(&local, Some(&joined), &pins).unwrap();
    assert_eq!(out.disposition, "QUARANTINED");
    // Quarantined state is likewise marked unsigned.
    assert_eq!(
        out.taint.get("witness_sig_dsse").and_then(Value::as_str),
        Some(swarm_taint::UNSIGNED_DERIVED)
    );
}

#[test]
fn verify_witness_signature_rejects_tampered_tier() {
    let wit = composite_key(0x51);
    let mut incoming =
        taint_vector("UNTRUSTED_EXTERNAL", &["agent-b"], 2, "did:io:witness-a", "wkey-1");
    let tsig_incoming = composite_sig(SWARM_TAINT_PAYLOAD_TYPE, &taint_body(&incoming), &wit);
    sign_taint(&mut incoming, &[tsig_incoming]);
    // Attacker lowers the tier post-signing.
    if let Value::Object(rows) = &mut incoming {
        for (k, x) in rows.iter_mut() {
            if k == "max_tier" {
                *x = s("TRUSTED_OPERATOR");
            }
        }
    }
    let ring = ring_of(&[(&wit.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &wit.pk)]);
    let e = swarm_taint::verify_witness_signature(&incoming, &ring).unwrap_err();
    assert_eq!(e.code, REJECT_SWARM_TAINT);
}

// ---------------------------------------------------------------------------
// T-0295: bounded hop_depth (MAX_HOP_DEPTH < SAFE_INT_MAX) + checked join
// ---------------------------------------------------------------------------

const SAFE_INT_MAX_T0295: i64 = 9_007_199_254_740_991;

fn hop_vector(hop: i64) -> Value {
    fixture::taint_vector(
        "USER_DIRECT",
        &["agent-a", "agent-b"],
        hop,
        "did:io:witness-a",
        "wkey-1",
    )
}

#[test]
fn hop_depth_bound_validation_is_exact_t0295() {
    let max = swarm_taint::MAX_HOP_DEPTH;
    assert_eq!(max, SAFE_INT_MAX_T0295 - 1);
    assert!(max < SAFE_INT_MAX_T0295);
    assert_eq!(swarm_taint::validate_swarm_taint(&hop_vector(0)), Ok(()));
    assert_eq!(swarm_taint::validate_swarm_taint(&hop_vector(max)), Ok(()));
    for bad in [SAFE_INT_MAX_T0295, SAFE_INT_MAX_T0295 + 1, i64::MAX] {
        let e = swarm_taint::validate_swarm_taint(&hop_vector(bad)).unwrap_err();
        assert_eq!(e.code, REJECT_SWARM_TAINT, "hop_depth {bad}");
        assert_eq!(
            e.msg, "hop_depth must not exceed MAX_HOP_DEPTH (SAFE_INT_MAX - 1)",
            "hop_depth {bad}"
        );
    }
    // Negative depths keep the pre-existing non-negative rejection.
    let e = swarm_taint::validate_swarm_taint(&hop_vector(-1)).unwrap_err();
    assert_eq!(e.code, REJECT_SWARM_TAINT);
    assert_eq!(e.msg, "hop_depth must be a non-negative integer");
}

#[test]
fn join_hop_depth_never_exceeds_safe_int_or_overflows_t0295() {
    let max = swarm_taint::MAX_HOP_DEPTH;
    // Joining at the bound yields exactly SAFE_INT_MAX: still a
    // serializable safe integer, and the result is canonicalizable.
    let joined = swarm_taint::join_swarm_taint(&hop_vector(max), &hop_vector(max - 1))
        .expect("join at MAX_HOP_DEPTH succeeds");
    assert_eq!(
        joined.get("hop_depth").and_then(Value::as_int),
        Some(SAFE_INT_MAX_T0295)
    );
    assert!(qor_verify_core::parse_strict(&qor_verify_core::canonicalize(&joined)).is_ok());

    // SAFE_INT_MAX and i64::MAX inputs reject with the exact structural
    // code instead of producing Value::Int(2^53) or panicking on overflow.
    for bad in [SAFE_INT_MAX_T0295, i64::MAX] {
        for (l, r) in [(bad, 1), (1, bad), (bad, bad)] {
            let e = swarm_taint::join_swarm_taint(&hop_vector(l), &hop_vector(r))
                .unwrap_err();
            assert_eq!(e.code, REJECT_SWARM_TAINT, "join({l}, {r})");
        }
        // Ingest of an over-bound incoming vector quarantines (fail closed).
        let out = swarm_taint::ingest_swarm_taint(
            &hop_vector(1),
            Some(&hop_vector(bad)),
            &["wkey-1".to_string()],
        )
        .expect("ingest returns an outcome");
        assert_eq!(out.disposition, "QUARANTINED", "incoming hop_depth {bad}");
    }
}
