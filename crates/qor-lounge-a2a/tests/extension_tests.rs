//! §5.1 tests — `A2A-Extensions` negotiation edge cases and the
//! PQ-profiled Agent Card JWS + ioID/KERI KEL lineage checks.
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

    pub struct CompositeKey {
        sig_seed: [u8; 32],
        ed_sk: ed25519_dalek::SigningKey,
        pub pk: Vec<u8>,
        pub keyid: String,
    }

    pub fn composite_key(seed: u8) -> CompositeKey {
        let (ml_pk, _sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[seed ^ 0xAA; 32]);
        let mut pk = ml_pk.into_bytes().to_vec();
        pk.extend_from_slice(&ed_sk.verifying_key().to_bytes());
        let mut buf = [0u8; 96];
        let n = keyid_ascii(AlgorithmId::MlDsa65Ed25519Rfc10073, &pk, &mut buf).unwrap();
        CompositeKey {
            sig_seed: [seed; 32],
            ed_sk,
            pk,
            keyid: String::from_utf8(buf[..n].to_vec()).unwrap(),
        }
    }

    impl CompositeKey {
        /// RFC 10073 composite signature over `msg` (ML-DSA-65 ctx=Label
        /// || Ed25519 over M').
        pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
            let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&self.sig_seed);
            let mut mp = [0u8; 256];
            let n = m_prime(b"", msg, &mut mp).unwrap();
            let ml_sig =
                sk.try_sign_with_seed(&self.sig_seed, &mp[..n], RFC10073_LABEL).unwrap();
            let ed_sig = self.ed_sk.sign(&mp[..n]).to_bytes();
            let mut sig = ml_sig.to_vec();
            sig.extend_from_slice(&ed_sig);
            sig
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
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use ed25519_dalek::Signer as _;
use qor_lounge_a2a::*;
use qor_verify_core::{keyid_ascii, AlgorithmId, Value};

#[test]
fn agent_card_jws_mldsa65_passes() {
    let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x61; 32]);
    let ml_pk = ml_pk.into_bytes().to_vec();
    let mut kid_buf = [0u8; 96];
    let n = keyid_ascii(AlgorithmId::MlDsa65, &ml_pk, &mut kid_buf).unwrap();
    let kid = String::from_utf8(kid_buf[..n].to_vec()).unwrap();
    let card = agent_card();
    let payload_b64 = card_payload_b64(&card);
    let header = format!("{{\"alg\":\"ml-dsa-65\",\"kid\":\"{kid}\"}}");
    let protected_b64 = b64url_encode(header.as_bytes());
    let mut input = protected_b64.clone();
    input.push('.');
    input.push_str(&payload_b64);
    let sig = ml_sk.try_sign_with_seed(&[0x61; 32], input.as_bytes(), b"").unwrap();
    let jws = Value::Object(vec![
        ("protected".into(), s(&protected_b64)),
        ("signature".into(), s(&b64url_encode(&sig))),
    ]);
    let ring = ring_of(&[(&kid, AlgorithmId::MlDsa65, &ml_pk)]);
    let payload = agent_card::verify_agent_card_jws(&jws, &payload_b64, &ring)
        .expect("PQ card JWS verifies");
    assert_eq!(payload, agent_card::canonical_card_bytes(&card).unwrap());
}

#[test]
fn agent_card_jws_rejects_classical_alg() {
    let card = agent_card();
    let payload_b64 = card_payload_b64(&card);
    let key = ed_key(0x62);
    let header = format!("{{\"alg\":\"ed25519-strict\",\"kid\":\"{}\"}}", key.keyid);
    let protected_b64 = b64url_encode(header.as_bytes());
    let mut input = protected_b64.clone();
    input.push('.');
    input.push_str(&payload_b64);
    let sig = key.sk.sign(input.as_bytes()).to_bytes();
    let jws = Value::Object(vec![
        ("protected".into(), s(&protected_b64)),
        ("signature".into(), s(&b64url_encode(&sig))),
    ]);
    let ring = ring_of(&[(&key.keyid, AlgorithmId::Ed25519Strict, &key.pk)]);
    let e = agent_card::verify_agent_card_jws(&jws, &payload_b64, &ring).unwrap_err();
    assert_eq!(e.code, REJECT_LOUNGE_INVALID);
}

#[test]
fn agent_card_jws_rejects_unpinned_kid_and_bad_sig() {
    let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x63; 32]);
    let ml_pk = ml_pk.into_bytes().to_vec();
    let mut kid_buf = [0u8; 96];
    let n = keyid_ascii(AlgorithmId::MlDsa65, &ml_pk, &mut kid_buf).unwrap();
    let kid = String::from_utf8(kid_buf[..n].to_vec()).unwrap();
    let card = agent_card();
    let payload_b64 = card_payload_b64(&card);
    let header = format!("{{\"alg\":\"ml-dsa-65\",\"kid\":\"{kid}\"}}");
    let protected_b64 = b64url_encode(header.as_bytes());
    let mut input = protected_b64.clone();
    input.push('.');
    input.push_str(&payload_b64);
    let sig = ml_sk.try_sign_with_seed(&[0x63; 32], input.as_bytes(), b"").unwrap();
    let jws = Value::Object(vec![
        ("protected".into(), s(&protected_b64)),
        ("signature".into(), s(&b64url_encode(&sig))),
    ]);
    // Empty ring -> unpinned kid.
    let e = agent_card::verify_agent_card_jws(&jws, &payload_b64, &KeyRing::new())
        .unwrap_err();
    assert_eq!(e.code, REJECT_SIGNATURE);
    // Wrong payload -> signature does not bind these bytes.
    let ring = ring_of(&[(&kid, AlgorithmId::MlDsa65, &ml_pk)]);
    let e = agent_card::verify_agent_card_jws(&jws, &b64url_encode(b"{\"forged\":true}"), &ring)
        .unwrap_err();
    assert_eq!(e.code, REJECT_SIGNATURE);
}

#[test]
fn controller_kel_lineage_binds_head_keys() {
    let (ml_pk, _ml_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x64; 32]);
    let ml_pk = ml_pk.into_bytes().to_vec();
    let pk_b64u = b64url_encode(&ml_pk);
    let kel_events = kel_chain("ml-dsa-65", &pk_b64u);
    let refs: Vec<&[u8]> = kel_events.iter().map(Vec::as_slice).collect();
    agent_card::check_controller_key_lineage(&refs, AlgorithmId::MlDsa65, &pk_b64u)
        .expect("head event binds the signing key");
    // A different key is NOT in the head's current_keys.
    let (other_pk, _s) = ml_dsa_65::KG::keygen_from_seed(&[0x65; 32]);
    let other_b64u = b64url_encode(&other_pk.into_bytes());
    let e = agent_card::check_controller_key_lineage(
        &refs,
        AlgorithmId::MlDsa65,
        &other_b64u,
    )
    .unwrap_err();
    assert_eq!(e.code, REJECT_SIGNATURE);
}

#[test]
fn negotiation_empty_uri_is_accepted_like_reference() {
    // Python `isinstance("", str)` accepts an empty uri — it simply is
    // not in the caller's supported set.
    let exts = Value::Array(vec![Value::Object(vec![
        ("uri".into(), s("")),
        ("required".into(), Value::Bool(false)),
    ])]);
    let out = extension::negotiate_extension(&exts, &[], Some(&[])).unwrap();
    assert!(out.is_empty());
    // Required empty-uri extension -> ExtensionSupportRequiredError.
    let exts2 = Value::Array(vec![Value::Object(vec![
        ("uri".into(), s("")),
        ("required".into(), Value::Bool(true)),
    ])]);
    let e = extension::negotiate_extension(&exts2, &[], Some(&[])).unwrap_err();
    assert_eq!(e.code, EXTENSION_SUPPORT_REQUIRED);
}
