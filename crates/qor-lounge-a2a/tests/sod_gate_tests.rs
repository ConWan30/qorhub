//! §5.2 tests — SoD commit gate with real `qor.dsse.v2` seat-record
//! signatures (composite RFC 10073 + ed25519-strict), the high-risk
//! authorization gate, path-glob matcher, x402 spend comparison, and
//! the full `lounge_a2a_v1_vectors.json` corpus replay (67 vectors,
//! 7 kinds) with exact `expect` codes.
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
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use qor_lounge_a2a::*;
use qor_verify_core::{parse_strict, sha256_hex, AlgorithmId, Value};
use std::collections::BTreeMap;

/// Committee signed by `kB/kW/kR` (one authorized key per seat) with the
/// matching keyid-authorizing policy and verification ring.
fn signed_committee() -> (Vec<Value>, Value, KeyRing, CompositeKey, CompositeKey, EdKey) {
    let k_b = composite_key(0x11);
    let k_w = composite_key(0x22);
    let k_r = ed_key(0x33);
    let pol = policy_with_keyids(&[
        ("BUILDER", vec![k_b.keyid.clone()]),
        ("WITNESS", vec![k_w.keyid.clone()]),
        ("REVIEWER", vec![k_r.keyid.clone()]),
    ]);
    let mut records = committee();
    let sig0 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[0]), &k_b);
    sign_record(&mut records[0], LOUNGE_PAYLOAD_TYPE, &[sig0]);
    let sig1 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[1]), &k_w);
    sign_record(&mut records[1], LOUNGE_PAYLOAD_TYPE, &[sig1]);
    let sig2 = ed_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[2]), &k_r);
    sign_record(&mut records[2], LOUNGE_PAYLOAD_TYPE, &[sig2]);
    let ring = ring_of(&[
        (&k_b.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_b.pk),
        (&k_w.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_w.pk),
        (&k_r.keyid, AlgorithmId::Ed25519Strict, &k_r.pk),
    ]);
    (records, pol, ring, k_b, k_w, k_r)
}

#[test]
fn sod_commit_signed_passes_with_real_composite_sigs() {
    let (records, pol, ring, _, _, _) = signed_committee();
    let out = sod_gate::check_sod_commit_signed(&records, &pol, ARTIFACT, &ring)
        .expect("signed three-seat committee commits");
    assert_eq!(out.state, TASK_STATE_COMPLETED);
    assert_eq!(out.roles, vec!["BUILDER", "REVIEWER", "WITNESS"]);
}

#[test]
fn sod_commit_signed_rejects_payload_swap() {
    let (mut records, pol, ring, _, _, k_r) = signed_committee();
    // REVIEWER envelope binds a DIFFERENT record body (signed over the
    // BUILDER record's payload): signature verifies but the payload is
    // not this record -> REJECT_SOD.
    let swapped_payload = canonical_body(&records[0]);
    let env = dsse_envelope(
        LOUNGE_PAYLOAD_TYPE,
        &swapped_payload,
        &[ed_sig(LOUNGE_PAYLOAD_TYPE, &swapped_payload, &k_r)],
    );
    if let Value::Object(rows) = &mut records[2] {
        for (k, v) in rows.iter_mut() {
            if k == "governance_sig_dsse" {
                *v = s(&b64url_encode(env.as_bytes()));
            }
        }
    }
    let e = sod_gate::check_sod_commit_signed(&records, &pol, ARTIFACT, &ring)
        .unwrap_err();
    assert_eq!(e.code, REJECT_SOD);
}

#[test]
fn sod_commit_signed_rejects_unpinned_keyid() {
    let (mut records, pol, ring, _, _, _) = signed_committee();
    let stranger = ed_key(0x44);
    // REVIEWER record signed by an unpinned keyid.
    let sig2 = ed_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[2]), &stranger);
    sign_record(&mut records[2], LOUNGE_PAYLOAD_TYPE, &[sig2]);
    let e = sod_gate::check_sod_commit_signed(&records, &pol, ARTIFACT, &ring)
        .unwrap_err();
    assert_eq!(e.code, REJECT_SIGNATURE);
}

#[test]
fn sod_commit_signed_rejects_forged_signature() {
    let (mut records, pol, ring, _, _, k_r) = signed_committee();
    // Envelope binds the correct payload but the signature is 64 random
    // bytes under a pinned keyid — binding holds, crypto must reject.
    let body = canonical_body(&records[2]);
    let env = dsse_envelope(
        LOUNGE_PAYLOAD_TYPE,
        &body,
        &[("ed25519-strict".into(), k_r.keyid.clone(), vec![0xEE; 64])],
    );
    if let Value::Object(rows) = &mut records[2] {
        for (k, v) in rows.iter_mut() {
            if k == "governance_sig_dsse" {
                *v = s(&b64url_encode(env.as_bytes()));
            }
        }
    }
    let e = sod_gate::check_sod_commit_signed(&records, &pol, ARTIFACT, &ring)
        .unwrap_err();
    assert_eq!(e.code, REJECT_SIGNATURE);
}

#[test]
fn sod_commit_signed_rejects_wrong_seat_signer() {
    // The REVIEWER record is signed by the BUILDER-authorized key: the
    // envelope verifies cryptographically, but that signer is not in
    // the REVIEWER seat's registered key_ids — wrong-seat signing keys
    // reject even when the record matches its claimed role.
    let k_b = composite_key(0x11);
    let k_w = composite_key(0x22);
    let k_r = ed_key(0x33);
    let pol = policy_with_keyids(&[
        ("BUILDER", vec![k_b.keyid.clone()]),
        ("WITNESS", vec![k_w.keyid.clone()]),
        ("REVIEWER", vec![k_r.keyid.clone()]),
    ]);
    let mut records = committee();
    let sig0 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[0]), &k_b);
    sign_record(&mut records[0], LOUNGE_PAYLOAD_TYPE, &[sig0]);
    let sig1 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[1]), &k_w);
    sign_record(&mut records[1], LOUNGE_PAYLOAD_TYPE, &[sig1]);
    // REVIEWER signed by k_b (authorized for BUILDER only).
    let sig2 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[2]), &k_b);
    sign_record(&mut records[2], LOUNGE_PAYLOAD_TYPE, &[sig2]);
    let ring = ring_of(&[
        (&k_b.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_b.pk),
        (&k_w.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_w.pk),
        (&k_r.keyid, AlgorithmId::Ed25519Strict, &k_r.pk),
    ]);
    let e = sod_gate::check_sod_commit_signed(&records, &pol, ARTIFACT, &ring)
        .unwrap_err();
    assert_eq!(e.code, REJECT_SEAT_IDENTITY_MISMATCH);
}

#[test]
fn sod_commit_signed_rejects_reused_signer_across_seats() {
    // A policy authorizing the same signer keyid under two seats lets
    // each record verify and match its claimed role — but one signing
    // key cannot establish two independent seats.
    let k_b = composite_key(0x11);
    let k_r = ed_key(0x33);
    let pol = policy_with_keyids(&[
        ("BUILDER", vec![k_b.keyid.clone()]),
        ("WITNESS", vec![k_b.keyid.clone()]),
        ("REVIEWER", vec![k_r.keyid.clone()]),
    ]);
    let mut records = committee();
    let sig0 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[0]), &k_b);
    sign_record(&mut records[0], LOUNGE_PAYLOAD_TYPE, &[sig0]);
    let sig1 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[1]), &k_b);
    sign_record(&mut records[1], LOUNGE_PAYLOAD_TYPE, &[sig1]);
    let sig2 = ed_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[2]), &k_r);
    sign_record(&mut records[2], LOUNGE_PAYLOAD_TYPE, &[sig2]);
    let ring = ring_of(&[
        (&k_b.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_b.pk),
        (&k_r.keyid, AlgorithmId::Ed25519Strict, &k_r.pk),
    ]);
    let e = sod_gate::check_sod_commit_signed(&records, &pol, ARTIFACT, &ring)
        .unwrap_err();
    assert_eq!(e.code, REJECT_SOD);
}

#[test]
fn sod_commit_signed_rejects_aliased_key_ids_sharing_one_public_key() {
    // A trusted registry may alias one public key under two key_ids
    // (inconsistent pins). Both envelopes verify and each record matches
    // its claimed role, but cross-seat disjointness is enforced on
    // verified key material (`pq::key_thumbprint`), not keyid strings —
    // the same key attesting BUILDER and WITNESS rejects.
    let k_b = composite_key(0x11);
    let k_r = ed_key(0x33);
    let alias = "alias:witness-shared".to_string();
    let pol = policy_with_keyids(&[
        ("BUILDER", vec![k_b.keyid.clone()]),
        ("WITNESS", vec![alias.clone()]),
        ("REVIEWER", vec![k_r.keyid.clone()]),
    ]);
    let mut records = committee();
    let sig0 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[0]), &k_b);
    sign_record(&mut records[0], LOUNGE_PAYLOAD_TYPE, &[sig0]);
    // WITNESS signed by the BUILDER key's secret but presented under
    // the alias keyid — cryptographically valid, same key material.
    let (alg, _kid, sig1) =
        composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[1]), &k_b);
    sign_record(&mut records[1], LOUNGE_PAYLOAD_TYPE, &[(alg, alias.clone(), sig1)]);
    let sig2 = ed_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[2]), &k_r);
    sign_record(&mut records[2], LOUNGE_PAYLOAD_TYPE, &[sig2]);
    let ring = ring_of(&[
        (&k_b.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_b.pk),
        (&alias, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_b.pk),
        (&k_r.keyid, AlgorithmId::Ed25519Strict, &k_r.pk),
    ]);
    let e = sod_gate::check_sod_commit_signed(&records, &pol, ARTIFACT, &ring)
        .unwrap_err();
    assert_eq!(e.code, REJECT_SOD);
}

#[test]
fn sod_commit_signed_passes_aliased_labels_with_distinct_keys() {
    // Positive control: a non-canonical alias key_id is still accepted
    // when it pins DISTINCT key material — only shared key material
    // across seats rejects.
    let k_b = composite_key(0x11);
    let k_w = composite_key(0x22);
    let k_r = ed_key(0x33);
    let alias = "alias:witness-shared".to_string();
    let pol = policy_with_keyids(&[
        ("BUILDER", vec![k_b.keyid.clone()]),
        ("WITNESS", vec![alias.clone()]),
        ("REVIEWER", vec![k_r.keyid.clone()]),
    ]);
    let mut records = committee();
    let sig0 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[0]), &k_b);
    sign_record(&mut records[0], LOUNGE_PAYLOAD_TYPE, &[sig0]);
    let (alg, _kid, sig1) =
        composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[1]), &k_w);
    sign_record(&mut records[1], LOUNGE_PAYLOAD_TYPE, &[(alg, alias.clone(), sig1)]);
    let sig2 = ed_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[2]), &k_r);
    sign_record(&mut records[2], LOUNGE_PAYLOAD_TYPE, &[sig2]);
    let ring = ring_of(&[
        (&k_b.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_b.pk),
        (&alias, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_w.pk),
        (&k_r.keyid, AlgorithmId::Ed25519Strict, &k_r.pk),
    ]);
    let out = sod_gate::check_sod_commit_signed(&records, &pol, ARTIFACT, &ring)
        .expect("distinct key material under alias labels commits");
    assert_eq!(out.state, TASK_STATE_COMPLETED);
    assert_eq!(out.roles, vec!["BUILDER", "REVIEWER", "WITNESS"]);
}

#[test]
fn sod_commit_signed_rejects_declared_key_id_not_signing() {
    // The record declares an authorized seat `key_id` it did not sign
    // with (signed by a different authorized key): the declaration is
    // not a verified signer -> reject.
    let k_b = composite_key(0x11);
    let k_w = composite_key(0x22);
    let k_r = ed_key(0x33);
    let k_r2 = ed_key(0x44);
    let pol = policy_with_keyids(&[
        ("BUILDER", vec![k_b.keyid.clone()]),
        ("WITNESS", vec![k_w.keyid.clone()]),
        ("REVIEWER", vec![k_r.keyid.clone(), k_r2.keyid.clone()]),
    ]);
    let mut records = committee();
    let sig0 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[0]), &k_b);
    sign_record(&mut records[0], LOUNGE_PAYLOAD_TYPE, &[sig0]);
    let sig1 = composite_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[1]), &k_w);
    sign_record(&mut records[1], LOUNGE_PAYLOAD_TYPE, &[sig1]);
    // Declare key_id = k_r2 (authorized) but sign with k_r.
    if let Value::Object(rows) = &mut records[2] {
        rows.push(("key_id".into(), s(&k_r2.keyid)));
    }
    let sig2 = ed_sig(LOUNGE_PAYLOAD_TYPE, &canonical_body(&records[2]), &k_r);
    sign_record(&mut records[2], LOUNGE_PAYLOAD_TYPE, &[sig2]);
    let ring = ring_of(&[
        (&k_b.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_b.pk),
        (&k_w.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_w.pk),
        (&k_r.keyid, AlgorithmId::Ed25519Strict, &k_r.pk),
        (&k_r2.keyid, AlgorithmId::Ed25519Strict, &k_r2.pk),
    ]);
    let e = sod_gate::check_sod_commit_signed(&records, &pol, ARTIFACT, &ring)
        .unwrap_err();
    assert_eq!(e.code, REJECT_SEAT_IDENTITY_MISMATCH);
}

#[test]
fn sod_commit_rejects_shared_root_across_seats() {
    // Sybil key-splitting (two records sharing one root controller
    // identity under distinct key_ids) cannot survive: a shared root
    // in two seats' registered sets is rejected at the policy layer
    // (REJECT_POLICY_ROOT_OVERLAP), and the record-level
    // REJECT_SYBIL_ROOT_OVERLAP stays as the second line of defense —
    // mirrored from the reference.
    let mut pol = policy();
    if let Value::Object(rows) = &mut pol {
        for (k, v) in rows.iter_mut() {
            if k == "seats" {
                *v = Value::Array(vec![
                    Value::Object(vec![
                        ("role".into(), s("BUILDER")),
                        ("controller_did".into(), s("did:io:builder01")),
                        (
                            "root_controllers".into(),
                            Value::Array(vec![Value::Object(vec![
                                ("kind".into(), s("ioID")),
                                ("id".into(), s("ioid-shared-01")),
                            ])]),
                        ),
                    ]),
                    Value::Object(vec![
                        ("role".into(), s("WITNESS")),
                        ("controller_did".into(), s("did:io:witness01")),
                        (
                            "root_controllers".into(),
                            Value::Array(vec![Value::Object(vec![
                                ("kind".into(), s("TPM_EK")),
                                ("id".into(), s("tpm-ek-witness-01")),
                            ])]),
                        ),
                    ]),
                    Value::Object(vec![
                        ("role".into(), s("REVIEWER")),
                        ("controller_did".into(), s("did:io:reviewer02")),
                        (
                            "root_controllers".into(),
                            Value::Array(vec![
                                Value::Object(vec![
                                    ("kind".into(), s("KERI_KEL")),
                                    ("id".into(), s("keri-kel-rev-01")),
                                ]),
                                Value::Object(vec![
                                    ("kind".into(), s("ioID")),
                                    ("id".into(), s("ioid-shared-01")),
                                ]),
                            ]),
                        ),
                    ]),
                ]);
            }
        }
    }
    let records = vec![
        seat_record("BUILDER", "did:io:builder01", "ioID", "ioid-shared-01"),
        seat_record("WITNESS", "did:io:witness01", "TPM_EK", "tpm-ek-witness-01"),
        seat_record("REVIEWER", "did:io:reviewer02", "ioID", "ioid-shared-01"),
    ];
    let e = sod_gate::check_sod_commit(&records, &pol, ARTIFACT).unwrap_err();
    assert_eq!(e.code, REJECT_POLICY_ROOT_OVERLAP);
}

#[test]
fn sod_commit_signed_rejects_alg_mismatch_pin() {
    let (records, pol, _, k_b, k_w, k_r) = signed_committee();
    // Pin the REVIEWER key under the WRONG alg (downgrade attempt).
    let ring = ring_of(&[
        (&k_b.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_b.pk),
        (&k_w.keyid, AlgorithmId::MlDsa65Ed25519Rfc10073, &k_w.pk),
        (&k_r.keyid, AlgorithmId::MlDsa44, &k_r.pk),
    ]);
    let e = sod_gate::check_sod_commit_signed(&records, &pol, ARTIFACT, &ring)
        .unwrap_err();
    assert_eq!(e.code, REJECT_SIGNATURE);
}

// ---------------------------------------------------------------------------
// High-risk signed gate (production completion gate)
// ---------------------------------------------------------------------------

fn ml65_approver(seed: u8) -> (Vec<u8>, fips204::ml_dsa_65::PrivateKey) {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    (pk.into_bytes().to_vec(), sk)
}

fn signed_approval(action: &Value, did: &str, seed: u8) -> Value {
    let digest = sod_gate::action_digest(action).unwrap();
    let (_pk, sk) = ml65_approver(seed);
    let sig = sk
        .try_sign_with_seed(&[seed; 32], digest.as_bytes(), b"")
        .unwrap();
    Value::Object(vec![
        ("action_digest".into(), s(&digest)),
        ("approver_did".into(), s(did)),
        ("suite".into(), s("ml-dsa-65")),
        ("signature_b64u".into(), s(&b64url_encode(&sig))),
    ])
}

fn high_risk_action() -> Value {
    parse_strict(br#"{"kind":"merge","paths":["ci/deploy.yml"]}"#).unwrap()
}

#[test]
fn high_risk_gate_signed_completes_on_trusted_approval() {
    let pol = policy();
    let action = high_risk_action();
    let (pk, _sk) = ml65_approver(0x71);
    let approval = signed_approval(&action, "did:io:human-1", 0x71);
    let mut approvers: BTreeMap<String, PinnedKey> = BTreeMap::new();
    approvers.insert(
        "did:io:human-1".into(),
        PinnedKey { alg: AlgorithmId::MlDsa65, public_key: pk },
    );
    let out = sod_gate::check_high_risk_gate_signed(
        &action,
        &pol,
        Some(&approval),
        &approvers,
    )
    .expect("trusted human PQ approval completes the gate");
    assert_eq!(out.state, TASK_STATE_COMPLETED);
    assert!(out.high_risk);
}

#[test]
fn high_risk_gate_signed_rejects_wrong_approver() {
    let pol = policy();
    let action = high_risk_action();
    // Approval is correctly formed and signed — but the DID is not a
    // trusted human approver.
    let approval = signed_approval(&action, "did:io:intruder", 0x71);
    let (pk, _sk) = ml65_approver(0x71);
    let mut approvers: BTreeMap<String, PinnedKey> = BTreeMap::new();
    approvers.insert(
        "did:io:human-1".into(),
        PinnedKey { alg: AlgorithmId::MlDsa65, public_key: pk },
    );
    let e = sod_gate::check_high_risk_gate_signed(
        &action,
        &pol,
        Some(&approval),
        &approvers,
    )
    .unwrap_err();
    assert_eq!(e.code, REJECT_APPROVAL_INVALID);
}

#[test]
fn high_risk_gate_signed_rejects_suite_mismatch() {
    let pol = policy();
    let action = high_risk_action();
    let (pk, _sk) = ml65_approver(0x71);
    // Approval declares ml-dsa-44 (signature is exactly 2420 bytes, so
    // the structural length check passes) but the approver's pinned key
    // is ML-DSA-65 — the declared suite does not match the pinned key.
    let digest = sod_gate::action_digest(&action).unwrap();
    let approval = Value::Object(vec![
        ("action_digest".into(), s(&digest)),
        ("approver_did".into(), s("did:io:human-1")),
        ("suite".into(), s("ml-dsa-44")),
        ("signature_b64u".into(), s(&b64url_encode(&vec![0xAB; 2420]))),
    ]);
    let mut approvers: BTreeMap<String, PinnedKey> = BTreeMap::new();
    approvers.insert(
        "did:io:human-1".into(),
        PinnedKey { alg: AlgorithmId::MlDsa65, public_key: pk },
    );
    let e = sod_gate::check_high_risk_gate_signed(
        &action,
        &pol,
        Some(&approval),
        &approvers,
    )
    .unwrap_err();
    assert_eq!(e.code, REJECT_APPROVAL_SUITE);
}

#[test]
fn high_risk_gate_signed_rejects_invalid_same_length_signature() {
    let pol = policy();
    let action = high_risk_action();
    let (pk, _sk) = ml65_approver(0x71);
    // 3309 bytes — the exact ml-dsa-65 length — but not a signature
    // over the digest bytes.
    let digest = sod_gate::action_digest(&action).unwrap();
    let approval = Value::Object(vec![
        ("action_digest".into(), s(&digest)),
        ("approver_did".into(), s("did:io:human-1")),
        ("suite".into(), s("ml-dsa-65")),
        ("signature_b64u".into(), s(&b64url_encode(&vec![0xCD; 3309]))),
    ]);
    let mut approvers: BTreeMap<String, PinnedKey> = BTreeMap::new();
    approvers.insert(
        "did:io:human-1".into(),
        PinnedKey { alg: AlgorithmId::MlDsa65, public_key: pk },
    );
    let e = sod_gate::check_high_risk_gate_signed(
        &action,
        &pol,
        Some(&approval),
        &approvers,
    )
    .unwrap_err();
    assert_eq!(e.code, REJECT_SIGNATURE);
}

#[test]
fn high_risk_gate_signed_pauses_without_approval_and_passes_low_risk() {
    let pol = policy();
    let action = high_risk_action();
    let out = sod_gate::check_high_risk_gate_signed(
        &action,
        &pol,
        None,
        &BTreeMap::new(),
    )
    .expect("no approval pauses, never errors");
    assert_eq!(out.state, TASK_STATE_AUTH_REQUIRED);
    assert!(out.high_risk);
    // Non-high-risk actions pass with no approver map at all.
    let low = parse_strict(br#"{"paths":["src/lib.rs"]}"#).unwrap();
    let out = sod_gate::check_high_risk_gate_signed(
        &low,
        &pol,
        None,
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(out.state, TASK_STATE_COMPLETED);
    assert!(!out.high_risk);
}

#[test]
fn approval_signature_ml65_binds_action_digest() {
    let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x71; 32]);
    let ml_pk = ml_pk.into_bytes().to_vec();
    let action = parse_strict(
        br#"{"paths":["ci/workflow.yml"],"x402_spend_atomic":"5"}"#,
    )
    .unwrap();
    let digest = sod_gate::action_digest(&action).unwrap();
    // The approval covers the digest hex-string bytes.
    let sig = ml_sk.try_sign_with_seed(&[0x71; 32], digest.as_bytes(), b"").unwrap();
    let approval = Value::Object(vec![
        ("action_digest".into(), s(&digest)),
        ("approver_did".into(), s("did:io:human-reviewer")),
        ("suite".into(), s("ml-dsa-65")),
        ("signature_b64u".into(), s(&b64url_encode(&sig))),
    ]);
    let pin = PinnedKey { alg: AlgorithmId::MlDsa65, public_key: ml_pk.clone() };
    sod_gate::verify_approval_signature(&approval, &action, &pin)
        .expect("real ML-DSA-65 approval verifies");
    // A signature over different bytes fails.
    let wrong = Value::Object(vec![
        ("action_digest".into(), s(&sha256_hex(b"different"))),
        ("approver_did".into(), s("did:io:human-reviewer")),
        ("suite".into(), s("ml-dsa-65")),
        ("signature_b64u".into(), s(&b64url_encode(&sig))),
    ]);
    let e = sod_gate::verify_approval_signature(&wrong, &action, &pin).unwrap_err();
    assert_eq!(e.code, REJECT_ACTION_DIGEST_MISMATCH);
    // A pinned key under a different algorithm than the declared suite
    // fails before any signature check.
    let wrong_alg = PinnedKey { alg: AlgorithmId::MlDsa44, public_key: ml_pk };
    let e = sod_gate::verify_approval_signature(&approval, &action, &wrong_alg)
        .unwrap_err();
    assert_eq!(e.code, REJECT_APPROVAL_SUITE);
}

// ---------------------------------------------------------------------------
// Malformed action `paths` — rejected before risk classification
// ---------------------------------------------------------------------------

#[test]
fn is_high_risk_rejects_scalar_paths() {
    let pol = policy();
    // A protected path presented as a scalar string must not reach the
    // matcher (a bare string used to iterate characters).
    let action = parse_strict(br#"{"paths":"ci/deploy.yml"}"#).unwrap();
    let e = sod_gate::is_high_risk(&action, &pol).unwrap_err();
    assert_eq!(e.code, REJECT_LOUNGE_INVALID);
    let e = sod_gate::check_high_risk_gate(&action, &pol, None).unwrap_err();
    assert_eq!(e.code, REJECT_LOUNGE_INVALID);
}

#[test]
fn is_high_risk_rejects_nonstring_and_empty_path_entries() {
    let pol = policy();
    let action = parse_strict(br#"{"paths":["src/lib.rs",42]}"#).unwrap();
    let e = sod_gate::is_high_risk(&action, &pol).unwrap_err();
    assert_eq!(e.code, REJECT_LOUNGE_INVALID);
    let action = parse_strict(br#"{"paths":["src/lib.rs",null]}"#).unwrap();
    let e = sod_gate::is_high_risk(&action, &pol).unwrap_err();
    assert_eq!(e.code, REJECT_LOUNGE_INVALID);
    let action = parse_strict(br#"{"paths":["src/lib.rs",""]}"#).unwrap();
    let e = sod_gate::is_high_risk(&action, &pol).unwrap_err();
    assert_eq!(e.code, REJECT_LOUNGE_INVALID);
    // Non-array non-string shapes reject identically.
    let action = parse_strict(br#"{"paths":7}"#).unwrap();
    let e = sod_gate::is_high_risk(&action, &pol).unwrap_err();
    assert_eq!(e.code, REJECT_LOUNGE_INVALID);
}

// ---------------------------------------------------------------------------
// Adversarial glob matcher + gate edge cases (beyond the corpus)
// ---------------------------------------------------------------------------

#[test]
fn glob_lf_cr_segments_cannot_evade() {
    // LF/CR inside a segment are matched by * / ? / ** — never silently
    // passed. This is the defined `qor.sod_policy.v1` glob contract.
    assert!(sod_gate::path_glob_match("ci/work\nflow.yml", "ci/work*"));
    assert!(sod_gate::path_glob_match("ci/work\rflow.yml", "ci/work?flow.yml"));
    assert!(sod_gate::path_glob_match("dir\n/sub/file.keys", "**/*.keys"));
    assert!(sod_gate::path_glob_match("a\n/b\nc/x", "a\n/**"));
    assert!(!sod_gate::path_glob_match("ci/work\nflow.yml", "ci/workflow.yml"));
    // '*' must never cross '/'.
    assert!(!sod_gate::path_glob_match("ci/a/b", "ci/*b*") || sod_gate::path_glob_match("ci/a/b", "ci/*/*"));
    assert!(sod_gate::path_glob_match("ci/a/b", "ci/*/*"));
    // Trailing "/**" matches the directory itself and all beneath.
    assert!(sod_gate::path_glob_match("ci", "ci/**"));
    assert!(sod_gate::path_glob_match("ci/deep/nested/x", "ci/**"));
    // Leading "**/" matches at the repository root too.
    assert!(sod_gate::path_glob_match("key-registry.json", "**/key-registry.json"));
    assert!(sod_gate::path_glob_match("config/keys/key-registry.json", "**/key-registry.json"));
    // Middle "**" is zero or more whole segments.
    assert!(sod_gate::path_glob_match("x/key-registry.json", "x/**/key-registry.json"));
    assert!(sod_gate::path_glob_match("x/a/b/c/key-registry.json", "x/**/key-registry.json"));
    // A "key-registry lookalike" does NOT match the protected glob.
    assert!(!sod_gate::path_glob_match("x/my-key-registry.json.bak", "x/**/key-registry.json"));
    // Case-sensitive, anchored.
    assert!(!sod_gate::path_glob_match("CI/workflow.yml", "ci/**"));
}

#[test]
fn big_atomic_spend_comparison_is_arbitrary_precision() {
    let pol = policy();
    // >u128 spend still compares exactly (string comparison).
    let action = Value::Object(vec![(
        "x402_spend_atomic".into(),
        s("340282366920938463463374607431768211456"),
    )]);
    assert!(sod_gate::is_high_risk(&action, &pol).unwrap());
    let action2 = Value::Object(vec![("x402_spend_atomic".into(), s("1000"))]);
    assert!(!sod_gate::is_high_risk(&action2, &pol).unwrap());
    let action3 = Value::Object(vec![("x402_spend_atomic".into(), s("1001"))]);
    assert!(sod_gate::is_high_risk(&action3, &pol).unwrap());
}

// ---------------------------------------------------------------------------
// Corpus replay — every vector in
// `docs/specs/v2/vectors/lounge_a2a_v1_vectors.json` (67 vectors, 7
// kinds) replayed against this crate with the exact `expect` code /
// outcome asserted, mirroring `test_lounge_a2a_v1_ref.py`.
// ---------------------------------------------------------------------------

/// corpus → crate `Value` (serde_json is dev-only).
fn to_value(j: &serde_json::Value) -> Value {
    match j {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => Value::Int(n.as_i64().expect("integer only")),
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Array(a) => Value::Array(a.iter().map(to_value).collect()),
        serde_json::Value::Object(o) => Value::Object(
            o.iter().map(|(k, v)| (k.clone(), to_value(v))).collect(),
        ),
    }
}

fn to_vec(j: &serde_json::Value) -> Vec<String> {
    j.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

fn corpus() -> Vec<serde_json::Value> {
    let raw: &[u8] = include_bytes!("../../../docs/specs/v2/vectors/lounge_a2a_v1_vectors.json");
    // The committed corpus is LF-only; strip \r so the test is stable
    // under a host `core.autocrlf=true` checkout.
    let text = String::from_utf8_lossy(raw).replace('\r', "");
    serde_json::from_str::<serde_json::Value>(&text).unwrap()["vectors"]
        .as_array()
        .unwrap()
        .clone()
}

fn expect_code(v: &serde_json::Value) -> &str {
    v["expect"].as_str().unwrap()
}

fn run_vector(v: &serde_json::Value) -> Result<String, String> {
    let kind = v["kind"].as_str().unwrap();
    match kind {
        "negotiation" => {
            let exts = to_value(&v["extensions"]);
            let supported = to_vec(&v["caller_supported"]);
            let header = to_vec(&v["header"]);
            match extension::negotiate_extension(&exts, &supported, Some(&header)) {
                Ok(n) => Ok(format!("PASS:{n:?}")),
                Err(e) => Err(e.code.to_string()),
            }
        }
        "sod_commit" => {
            let policy = to_value(&v["policy"]);
            let records: Vec<Value> =
                v["records"].as_array().unwrap().iter().map(to_value).collect();
            let artifact = v["artifact_sha256"].as_str().unwrap();
            match sod_gate::check_sod_commit(&records, &policy, artifact) {
                Ok(_) => Ok("PASS".into()),
                Err(e) => Err(e.code.to_string()),
            }
        }
        "policy" => {
            let policy = to_value(&v["policy"]);
            match sod_gate::validate_sod_policy(&policy) {
                Ok(()) => Ok("PASS".into()),
                Err(e) => Err(e.code.to_string()),
            }
        }
        "high_risk" => {
            let policy = to_value(&v["policy"]);
            let action = to_value(&v["action"]);
            let approval = if v["approval"].is_null() {
                None
            } else {
                Some(to_value(&v["approval"]))
            };
            match sod_gate::check_high_risk_gate(
                &action, &policy, approval.as_ref(),
            ) {
                Ok(out) => Ok(out.state.to_string()),
                Err(e) => Err(e.code.to_string()),
            }
        }
        "taint_join" => {
            let local = to_value(&v["local"]);
            let incoming = to_value(&v["incoming"]);
            match swarm_taint::join_swarm_taint(&local, &incoming) {
                Ok(t) => Ok(format!(
                    "{}|{}|{}",
                    t.get("max_tier").and_then(Value::as_str).unwrap(),
                    t.get("allowed_readers")
                        .and_then(Value::as_array)
                        .unwrap()
                        .iter()
                        .map(|r| r.as_str().unwrap())
                        .collect::<Vec<_>>()
                        .join(","),
                    t.get("hop_depth").and_then(Value::as_int).unwrap(),
                )),
                Err(e) => Err(e.code.to_string()),
            }
        }
        "taint_ingest" => {
            let local = to_value(&v["local"]);
            let incoming = if v["incoming"].is_null() {
                None
            } else {
                Some(to_value(&v["incoming"]))
            };
            let pinned = to_vec(&v["pinned_witness_key_ids"]);
            match swarm_taint::ingest_swarm_taint(&local, incoming.as_ref(), &pinned) {
                Ok(out) => Ok(format!(
                    "{}|{}|{}|{}",
                    out.disposition,
                    out.taint.get("max_tier").and_then(Value::as_str).unwrap(),
                    out.taint
                        .get("allowed_readers")
                        .and_then(Value::as_array)
                        .unwrap()
                        .iter()
                        .map(|r| r.as_str().unwrap())
                        .collect::<Vec<_>>()
                        .join(","),
                    out.taint.get("hop_depth").and_then(Value::as_int).unwrap(),
                )),
                Err(e) => Err(e.code.to_string()),
            }
        }
        "schema" => {
            let obj = to_value(&v["object"]);
            let r = match v["target"].as_str().unwrap() {
                "swarm_taint" => swarm_taint::validate_swarm_taint(&obj),
                "lounge" => sod_gate::validate_lounge(&obj),
                t => panic!("unknown schema target {t}"),
            };
            match r {
                Ok(()) => Ok("PASS".into()),
                Err(e) => Err(e.code.to_string()),
            }
        }
        "hop_depth" => {
            let prev = v["previous_hop_depth"].as_i64().unwrap();
            let incoming = to_value(&v["incoming"]);
            match swarm_taint::check_hop_depth(prev, &incoming) {
                Ok(()) => Ok("PASS".into()),
                Err(e) => Err(e.code.to_string()),
            }
        }
        other => panic!("unknown kind {other}"),
    }
}

#[test]
fn corpus_all_67() {
    let vectors = corpus();
    assert_eq!(vectors.len(), 67, "corpus count drift");
    let mut failures = Vec::new();
    for v in &vectors {
        let kind = v["kind"].as_str().unwrap();
        let name = v["name"].as_str().unwrap();
        let expect = &v["expect"];
        let result = run_vector(v);
        let pass = match (kind, expect) {
            // String-code expectations.
            (_, serde_json::Value::String(code)) => match &result {
                Err(c) => c == code,
                Ok(s) if code == "PASS" => s.starts_with("PASS"),
                Ok(s) => s == code,
            },
            // Structured outcome expectations (taint_join / taint_ingest).
            ("taint_join", serde_json::Value::Object(_)) => match &result {
                Ok(s) => {
                    let exp = format!(
                        "{}|{}|{}",
                        expect["max_tier"].as_str().unwrap(),
                        expect["allowed_readers"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|r| r.as_str().unwrap())
                            .collect::<Vec<_>>()
                            .join(","),
                        expect["hop_depth"].as_i64().unwrap(),
                    );
                    *s == exp
                }
                Err(_) => false,
            },
            ("taint_ingest", serde_json::Value::Object(_)) => match &result {
                Ok(s) => {
                    let exp = format!(
                        "{}|{}|{}|{}",
                        expect["disposition"].as_str().unwrap(),
                        expect["max_tier"].as_str().unwrap(),
                        expect["allowed_readers"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|r| r.as_str().unwrap())
                            .collect::<Vec<_>>()
                            .join(","),
                        expect["hop_depth"].as_i64().unwrap(),
                    );
                    *s == exp
                }
                Err(_) => false,
            },
            _ => panic!("unexpected expect shape for {kind}/{name}"),
        };
        if !pass {
            failures.push(format!("{kind}/{name}: expect {} got {:?}", expect_code(v), result));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ---------------------------------------------------------------------------
// T-0294: bounded-time glob matcher — semantic equivalence + DoS regression
// ---------------------------------------------------------------------------

/// Verbatim copy of the recursive backtracking matcher as it stood
/// before T-0294 (base 4fc3baf). Used only as a differential oracle on
/// small inputs, where its exponential worst case cannot blow up.
mod glob_oracle_t0294 {
    pub fn path_glob_match(path: &str, pattern: &str) -> bool {
        let path = path.strip_prefix("./").unwrap_or(path);
        let pattern = pattern.strip_prefix("./").unwrap_or(pattern);
        let p_segs: Vec<&str> = path.split('/').collect();
        let g_segs: Vec<&str> = pattern.split('/').collect();
        match_at(&p_segs, &g_segs)
    }

    fn match_at(p_segs: &[&str], g_segs: &[&str]) -> bool {
        match g_segs.first() {
            None => p_segs.is_empty(),
            Some(&"**") => {
                if g_segs.len() == 1 {
                    true
                } else {
                    (0..=p_segs.len())
                        .any(|k| match_at(&p_segs[k..], &g_segs[1..]))
                }
            }
            Some(&seg) => {
                !p_segs.is_empty()
                    && seg_match(seg, p_segs[0])
                    && match_at(&p_segs[1..], &g_segs[1..])
            }
        }
    }

    fn seg_match(pattern: &str, seg: &str) -> bool {
        let pat: Vec<char> = pattern.chars().collect();
        let s: Vec<char> = seg.chars().collect();
        seg_match_at(&pat, &s)
    }

    fn seg_match_at(pat: &[char], s: &[char]) -> bool {
        match pat.first() {
            None => s.is_empty(),
            Some(&'*') => {
                (0..=s.len()).any(|k| seg_match_at(&pat[1..], &s[k..]))
            }
            Some(&'?') => !s.is_empty() && seg_match_at(&pat[1..], &s[1..]),
            Some(&c) => {
                !s.is_empty() && s[0] == c && seg_match_at(&pat[1..], &s[1..])
            }
        }
    }
}

/// Every string over `alphabet` of length `0..=max_len`.
#[cfg(not(miri))]
fn glob_strings_t0294(alphabet: &[char], max_len: usize) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut cur = vec![String::new()];
    for _ in 0..max_len {
        let mut next = Vec::new();
        for s in &cur {
            for &c in alphabet {
                let mut t = s.clone();
                t.push(c);
                next.push(t);
            }
        }
        out.extend(next.iter().cloned());
        cur = next;
    }
    out
}

fn assert_glob_equivalent_t0294(
    paths: &[String],
    patterns: &[String],
) -> usize {
    let mut pairs = 0;
    for path in paths {
        for pattern in patterns {
            let want = glob_oracle_t0294::path_glob_match(path, pattern);
            let got = sod_gate::path_glob_match(path, pattern);
            assert_eq!(
                got, want,
                "glob semantics changed: path={path:?} pattern={pattern:?}"
            );
            pairs += 1;
        }
    }
    pairs
}

#[test]
fn glob_semantics_match_recursive_oracle_exhaustively() {
    let mut pairs = 0;
    #[cfg(not(miri))]
    {
        // Character-level wildcards, separators, dot, LF/CR.
        let a1 = ['a', 'b', '*', '?', '/', '.'];
        pairs += assert_glob_equivalent_t0294(
            &glob_strings_t0294(&a1, 3),
            &glob_strings_t0294(&a1, 4),
        );
        let a2 = ['a', '*', '/', '\n', '\r', '?'];
        pairs += assert_glob_equivalent_t0294(
            &glob_strings_t0294(&a2, 3),
            &glob_strings_t0294(&a2, 4),
        );
        // Multi-byte UTF-8 scalars are matched as whole chars.
        let a3 = ['\u{e9}', '\u{1f600}', '*', '?', '/', 'a'];
        pairs += assert_glob_equivalent_t0294(
            &glob_strings_t0294(&a3, 3),
            &glob_strings_t0294(&a3, 3),
        );
        // Segment-level structure: `**` vs `***`/`**a`, empty segments,
        // `./` prefixes on either side.
        let segs = ["a", "b", "*", "**", "?", "a*", "*b", "", "***", "**a", "."];
        let mut patterns = Vec::new();
        for x in segs {
            patterns.push(x.to_string());
            for y in segs {
                patterns.push(format!("{x}/{y}"));
                for z in segs {
                    patterns.push(format!("{x}/{y}/{z}"));
                }
            }
        }
        let prefixed: Vec<String> =
            patterns.iter().map(|p| format!("./{p}")).collect();
        patterns.extend(prefixed);
        let psegs = ["a", "b", "", ".", "a\nb", "\u{e9}", "ab"];
        let mut paths = Vec::new();
        for x in psegs {
            paths.push(x.to_string());
            for y in psegs {
                paths.push(format!("{x}/{y}"));
                for z in psegs {
                    paths.push(format!("{x}/{y}/{z}"));
                }
            }
        }
        let prefixed: Vec<String> =
            paths.iter().map(|p| format!("./{p}")).collect();
        paths.extend(prefixed);
        pairs += assert_glob_equivalent_t0294(&paths, &patterns);
    }
    // Under Miri the interpreted sweep is slow, so a compact
    // deterministic subset still covers *, **, ?, ./, empty
    // segments, LF/CR and multi-byte UTF-8 while finishing quickly.
    #[cfg(miri)]
    {
        // Miri interprets every call, so the sweep is a small explicit
        // differential set (paths x patterns) instead of an exhaustive
        // enumeration. It still covers *, **, ?, ./ prefixes, empty
        // segments, LF/CR and multi-byte UTF-8, on both the path and the
        // pattern side, and compares against the same oracle.
        let paths: Vec<String> = [
            "", "a", "b", ".", "..", "a/b", "a/b/c", "./a",
            "./a/b", "a/", "/a", "a//b", "a/*", "a?b", "a\nb",
            "a\rb", "\u{e9}", "\u{e9}/a", "\u{1f600}", "ab",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let patterns: Vec<String> = [
            "", "*", "**", "?", "a*", "?a", "*/b", "**/*", "./*",
            "***", "a//b", "a\nb", "a\rb", "\u{1f600}/*", "*/\u{e9}",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        pairs += assert_glob_equivalent_t0294(&paths, &patterns);
    }
    #[cfg(not(miri))]
    let min_pairs = 100_000;
    #[cfg(miri)]
    let min_pairs = 100;
    assert!(pairs > min_pairs, "differential corpus too small: {pairs}");
}

#[test]
fn glob_semantics_edge_cases() {
    use sod_gate::path_glob_match as m;
    // Empty strings.
    assert!(m("", ""));
    assert!(m("", "*"));
    assert!(!m("", "?"));
    assert!(m("", "**"));
    assert!(!m("a", ""));
    assert!(!m("", "a"));
    // `*` / `?` stay inside one segment.
    assert!(m("abc", "*"));
    assert!(m("abc", "a?c"));
    assert!(!m("ac", "a?c"));
    assert!(!m("a/b", "a?b"));
    assert!(!m("a/b", "*"));
    assert!(m("a/b", "*/*"));
    // Only a whole `**` segment is a globstar; `***` and `**a` are
    // ordinary segment wildcards.
    assert!(!m("a/b/c", "***"));
    assert!(m("abc", "***"));
    assert!(m("a/b/c", "***/*/*"));
    assert!(m("xxa", "**a"));
    assert!(!m("x/xa", "**a"));
    // Trailing `/**` includes the directory itself.
    assert!(m("ci", "ci/**"));
    assert!(m("ci/", "ci/**"));
    assert!(!m("cix", "ci/**"));
    assert!(!m("ci", "ci/**/x"));
    // Leading / middle `**` span zero or more whole segments.
    assert!(m("x", "**/x"));
    assert!(m("a/b/x", "**/**/x"));
    assert!(!m("a/b/y", "**/**/x"));
    // Empty segments are real segments.
    assert!(m("a//b", "a/**/b"));
    assert!(m("a//b", "a/*/b"));
    assert!(!m("a/b", "a//b"));
    // A single leading `./` is stripped from both sides.
    assert!(m("./ci/x", "ci/*"));
    assert!(m("ci/x", "./ci/*"));
    assert!(!m("././ci/x", "ci/*"));
    // UTF-8: `?` is one scalar value, not one byte.
    assert!(m("\u{e9}", "?"));
    assert!(m("\u{1f600}.keys", "?*.keys"));
    assert!(!m("\u{e9}", "??"));
    // LF/CR inside a segment match wildcards.
    assert!(m("a\nb", "a?b"));
    assert!(m("a\rb", "a*b"));
    // Case-sensitive and anchored.
    assert!(!m("A", "a"));
    assert!(!m("abc", "ab"));
    assert!(!m("abc", "bc"));
}

/// Generous CI-safe bound: the bounded matcher finishes these inputs
/// in a few milliseconds at most, while the former exponential
/// backtracking needed minutes to hours. Not used under Miri, where
/// wall-clock time reflects interpreter overhead, not the algorithm.
#[cfg(not(miri))]
const GLOB_DOS_BOUND_T0294: std::time::Duration =
    std::time::Duration::from_millis(500);

fn assert_glob_bounded_t0294(path: &str, pattern: &str, want: bool) {
    #[cfg(not(miri))]
    let start = std::time::Instant::now();
    let got = sod_gate::path_glob_match(path, pattern);
    #[cfg(not(miri))]
    {
        let elapsed = start.elapsed();
        println!(
            "glob DoS case: path_len={} pattern_len={} -> {got} in {elapsed:?}",
            path.len(),
            pattern.len()
        );
        assert_eq!(got, want, "path={path:?} pattern={pattern:?}");
        assert!(
            elapsed < GLOB_DOS_BOUND_T0294,
            "glob match took {elapsed:?} (bound {GLOB_DOS_BOUND_T0294:?})"
        );
    }
    // Under Miri: still run the adversarial call and check the exact
    // result (Miri itself flags runaway recursion / UB), no clock.
    #[cfg(miri)]
    {
        println!(
            "glob DoS case (miri): path_len={} pattern_len={} -> {got}",
            path.len(),
            pattern.len()
        );
        assert_eq!(got, want, "path={path:?} pattern={pattern:?}");
    }
}

#[test]
fn glob_repeated_star_mismatch_is_bounded() {
    // Segment-level `*`: k stars then a literal that never occurs.
    let path = "a".repeat(200);
    assert_glob_bounded_t0294(&path, &format!("{}b", "*".repeat(40)), false);
    assert_glob_bounded_t0294(
        &path,
        &format!("{}b", "a*".repeat(40)),
        false,
    );
    assert_glob_bounded_t0294(
        &path,
        &format!("{}a", "*?".repeat(40)),
        true,
    );
    // Same shape inside one segment of a multi-segment path.
    assert_glob_bounded_t0294(
        &format!("ci/{path}/x"),
        &format!("ci/{}b/*", "*".repeat(30)),
        false,
    );
}

#[test]
fn glob_repeated_globstar_mismatch_is_bounded() {
    // Segment-level `**`: many globstars then a mismatching literal.
    let path = "a/".repeat(60);
    assert_glob_bounded_t0294(&path, &format!("{}x", "**/".repeat(30)), false);
    assert_glob_bounded_t0294(
        &format!("{path}x"),
        &format!("{}x", "**/".repeat(30)),
        true,
    );
    assert_glob_bounded_t0294(
        &"a/".repeat(40),
        &format!("{}b", "**/a/".repeat(20)),
        false,
    );
    // Mixed `**` and `*` segments.
    assert_glob_bounded_t0294(
        &"aa/".repeat(40),
        &format!("{}b", "**/*a/".repeat(15)),
        false,
    );
}

#[test]
fn glob_large_inputs_are_bounded_in_time_and_stack() {
    // Hundreds of segments / chars with adversarial wildcards:
    // polynomial time and constant call-stack depth. Under Miri the
    // same shapes run at reduced sizes so the job stays fast.
    #[cfg(not(miri))]
    let (segs, chars, plain) = (600, 600, 3000);
    #[cfg(miri)]
    let (segs, chars, plain) = (12, 24, 32);
    assert_glob_bounded_t0294(
        &"a/".repeat(segs),
        &format!("{}x", "**/".repeat(segs / 2)),
        false,
    );
    assert_glob_bounded_t0294(
        &"a".repeat(chars),
        &format!("{}b", "*a".repeat(chars / 2)),
        false,
    );
    assert_glob_bounded_t0294(&"seg/".repeat(plain), "**", true);
}
