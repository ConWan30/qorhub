//! T-0274 offline deterministic Rail A suite: Rekor v2 hashedrekord
//! (RFC 6962 + C2SP quorum), SCRAPI `201`/`202`+`204`+`200` receipt
//! flows over wire CBOR, RFC 3161 TSA (EKU/ESSCertIDv2/genTime/
//! revocation), OpenTimestamps op chains, and end-to-end cryptographic
//! `VERIFIED_ANCHORED_PQ` elevation through `qor-verify-core`.
//! Zero live network — every client runs on `QueueTransport`.

use ed25519_dalek::Signer;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner};
use fips204::ml_dsa_44;
use qor_anchor::policy::load_policy_json;
use qor_anchor::rekor_v2::*;
use qor_anchor::rfc3161_ots::*;
use qor_anchor::scitt_scrapi::*;
use qor_anchor::*;
use qor_verify_core::anchor_v2::{
    self, AnchorDoc, AnchorPolicy, AnchorQuorum, TrustedWitness,
};
use qor_verify_core::{b64_decode_strict, b64_encode, VerdictCode};
use sha2::{Digest, Sha256};

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn resp(status: u16, headers: &[(&str, &str)], body: Vec<u8>) -> TransportResponse {
    TransportResponse {
        status,
        headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        body,
    }
}

// --- real C2SP fixtures ----------------------------------------------

fn real_signed_checkpoint() -> (String, Vec<TrustedWitness>) {
    let origin = "qorhub.dev/anchor-log";
    let size = 8u64;
    let ts = 1_798_000_000u64;
    let root = sha256(b"qorhub-session-root");
    let body_text = format!("{origin}\n{size}\n{}\n", b64_encode(&root));

    let seed44 = [0x42u8; 32];
    let (ml_pk, ml_sk) = ml_dsa_44::KG::keygen_from_seed(&seed44);
    let ml_pk = ml_pk.into_bytes();
    let msg = anchor_v2::mldsa44_cosigned_message("wit-mldsa", ts, origin, size, &root).unwrap();
    let sig = ml_sk.try_sign_with_seed(&seed44, &msg, b"").unwrap();
    let mut blob =
        anchor_v2::compute_key_id("wit-mldsa", anchor_v2::SIG_TYPE_MLDSA44, &ml_pk).unwrap().to_vec();
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&sig);
    let text_ml = format!("{body_text}\u{2014} wit-mldsa {}", b64_encode(&blob));

    let ed_seed = [0x24u8; 32];
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
    let ed_pk = ed_sk.verifying_key().to_bytes();
    let sig_ed = ed_sk.sign(&anchor_v2::ed25519_cosigned_message(ts, &body_text));
    let mut blob_ed =
        anchor_v2::compute_key_id("wit-ed25519", anchor_v2::SIG_TYPE_ED25519, &ed_pk)
            .unwrap()
            .to_vec();
    blob_ed.extend_from_slice(&ts.to_be_bytes());
    blob_ed.extend_from_slice(&sig_ed.to_bytes());
    let text_both = format!("{text_ml}\n\u{2014} wit-ed25519 {}", b64_encode(&blob_ed));

    (
        text_both,
        vec![
            TrustedWitness {
                key_name: "wit-mldsa".to_string(),
                sig_type: anchor_v2::SIG_TYPE_MLDSA44,
                public_key: ml_pk.to_vec(),
            },
            TrustedWitness {
                key_name: "wit-ed25519".to_string(),
                sig_type: anchor_v2::SIG_TYPE_ED25519,
                public_key: ed_pk.to_vec(),
            },
        ],
    )
}

fn policy(witnesses: &[TrustedWitness], scitt_kids: Vec<[u8; 32]>) -> AnchorPolicy {
    AnchorPolicy {
        quorum: AnchorQuorum::RailA,
        witnesses: witnesses.to_vec(),
        trusted_scitt_kids: scitt_kids,
        min_c2sp_cosignatures: 2,
        rail_b_chain_ids: Vec::new(),
    }
}

/// Build a real 8-leaf RFC 6962 tree and return (audit path for
/// `leaf_index`, root).
fn rfc6962_tree(leaf: &[u8], leaf_index: usize) -> (Vec<[u8; 32]>, [u8; 32], [u8; 32]) {
    let leaf_h = |d: &[u8]| sha256(&[&[0x00u8], d].concat());
    let inner = |a: &[u8; 32], b: &[u8; 32]| sha256(&[&[0x01u8], &a[..], &b[..]].concat());
    let l: Vec<[u8; 32]> = (0..8)
        .map(|i| if i == leaf_index { leaf_h(leaf) } else { leaf_h(&[i as u8]) })
        .collect();
    let n: Vec<[u8; 32]> = (0..4).map(|i| inner(&l[2 * i], &l[2 * i + 1])).collect();
    let root = inner(&inner(&n[0], &n[1]), &inner(&n[2], &n[3]));
    // audit path for index 3 in an 8-leaf tree: [h2, n01, n4567]
    let path = vec![l[2], n[0], inner(&n[2], &n[3])];
    (path, root, l[leaf_index])
}

fn rekor_response(leaf_body: &[u8], checkpoint: &str, path: &[[u8; 32]], root: &[u8; 32]) -> Vec<u8> {
    serde_json::json!({
        "0123abcd": {
            "body": b64_encode(leaf_body),
            "verification": {
                "inclusionProof": {
                    "checkpoint": checkpoint,
                    "hashes": path.iter().map(|h| hex(h)).collect::<Vec<_>>(),
                    "logIndex": 3,
                    "rootHash": hex(root),
                    "treeSize": 8
                }
            }
        }
    })
    .to_string()
    .into_bytes()
}

// --- Rekor v2 ---------------------------------------------------------

#[test]
fn rekor_v2_hashedrekord_e2e() {
    let (_unused_checkpoint, witnesses) = real_signed_checkpoint();
    let leaf = b"canonical-hashedrekord-entry";
    let (path, root, _) = rfc6962_tree(leaf, 3);
    // checkpoint's committed root must equal the computed tree root —
    // rebuild the checkpoint against the tree root so the binding holds.
    let origin = "qorhub.dev/anchor-log";
    let ts = 1_798_000_000u64;
    let body_text = format!("{origin}\n8\n{}\n", b64_encode(&root));
    let seed44 = [0x42u8; 32];
    let (_pk, sk) = ml_dsa_44::KG::keygen_from_seed(&seed44);
    let sig = sk
        .try_sign_with_seed(
            &seed44,
            &anchor_v2::mldsa44_cosigned_message("wit-mldsa", ts, origin, 8, &root).unwrap(),
            b"",
        )
        .unwrap();
    let mut blob = anchor_v2::compute_key_id("wit-mldsa", anchor_v2::SIG_TYPE_MLDSA44, &witnesses[0].public_key).unwrap().to_vec();
    blob.extend_from_slice(&ts.to_be_bytes());
    blob.extend_from_slice(&sig);
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x24u8; 32]);
    let sig_ed = ed_sk.sign(&anchor_v2::ed25519_cosigned_message(ts, &body_text));
    let mut blob2 =
        anchor_v2::compute_key_id("wit-ed25519", anchor_v2::SIG_TYPE_ED25519, &witnesses[1].public_key)
            .unwrap()
            .to_vec();
    blob2.extend_from_slice(&ts.to_be_bytes());
    blob2.extend_from_slice(&sig_ed.to_bytes());
    let checkpoint = format!(
        "{body_text}\u{2014} wit-mldsa {}\n\u{2014} wit-ed25519 {}",
        b64_encode(&blob),
        b64_encode(&blob2)
    );

    let mut t = QueueTransport::default();
    t.responses.push_back(resp(201, &[], rekor_response(leaf, &checkpoint, &path, &root)));

    let submission = hashedrekord_submission(&sha256(b"PAE-hash"), "c2ln", "c3BraQ==");
    let proof = submit_entry(&mut t, "https://rekor.example.com", &submission).unwrap();
    assert_eq!(t.requests.len(), 1);
    assert_eq!(t.requests[0].0, Method::Post);
    assert!(t.requests[0].1.ends_with("/api/v2/entries"));
    assert_eq!(t.requests[0].2.as_deref(), Some("application/json"));
    assert_eq!(proof.leaf_index, 3);
    assert_eq!(proof.tree_size, 8);
    assert_eq!(proof.inclusion_path.len(), 3);

    // Root binding + quorum, then verdict elevation.
    let session_root = sha256(b"qorhub-session-root");
    let pol = policy(&witnesses, Vec::new());
    let summary =
        verify_rekor_anchor(&proof, session_root, 1_798_000_000, &pol).expect("verified");
    assert!(summary.rail_a_ok);

    let anchor = AnchorDoc {
        session_root_sha256: session_root,
        anchored_epoch: 1_798_000_000,
        checkpoint_texts: Some(vec![checkpoint]),
        hash_envelope: None,
        scitt_receipt: None,
        rfc3161: None,
        ots: None,
        rail_b: None,
    };
    assert_eq!(
        anchor_v2::grade_chain_with_anchor(true, Some(&anchor), &pol, false),
        VerdictCode::VerifiedAnchoredPq
    );
    // Missing anchor never inflates.
    assert_eq!(
        anchor_v2::grade_chain_with_anchor(
            true,
            None::<&dyn anchor_v2::AnchorReceipt>,
            &pol,
            false,
        ),
        VerdictCode::CryptographicChainValidUnanchored
    );
}

/// Flip the last byte of the last `— <name> <b64>` cosignature's
/// decoded blob and re-encode — hits the crypto path, not the parser.
fn flip_last_sig(text: &str) -> String {
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    let last = lines.last().unwrap().clone();
    let (name, b64) = last.strip_prefix("\u{2014} ").unwrap().split_once(' ').unwrap();
    let mut blob = b64_decode_strict(b64).unwrap();
    let n = blob.len();
    blob[n - 1] ^= 0x01;
    *lines.last_mut().unwrap() = format!("\u{2014} {name} {}", b64_encode(&blob));
    lines.join("\n")
}

#[test]
fn rekor_v2_forged_cosig_fails_quorum() {
    let (checkpoint, witnesses) = real_signed_checkpoint();
    let checkpoint = flip_last_sig(&checkpoint);

    let leaf = b"canonical-hashedrekord-entry";
    let (path, root, _) = rfc6962_tree(leaf, 3);
    let proof = RekorProof {
        leaf_index: 3,
        tree_size: 8,
        inclusion_path: path,
        checkpoint_text: checkpoint,
        leaf_body: leaf.to_vec(),
    };
    // Merkle root won't match the forged checkpoint's committed root
    // anyway, so evaluate the checkpoint path directly:
    let anchor = AnchorDoc {
        session_root_sha256: sha256(b"x"),
        anchored_epoch: 1,
        checkpoint_texts: Some(vec![proof.checkpoint_text.clone()]),
        hash_envelope: None,
        scitt_receipt: None,
        rfc3161: None,
        ots: None,
        rail_b: None,
    };
    let pol = policy(&witnesses, Vec::new());
    assert!(anchor_v2::evaluate_anchor_policy(&anchor, &pol).is_err());
    assert_eq!(
        anchor_v2::grade_chain_with_anchor(true, Some(&anchor), &pol, false),
        VerdictCode::FailAnchorQuorumUnmet
    );
    let _ = root;
}

#[test]
fn rekor_v2_tampered_proof_path_fails() {
    let (checkpoint, witnesses) = real_signed_checkpoint();
    let leaf = b"canonical-hashedrekord-entry";
    let (mut path, _root, _) = rfc6962_tree(leaf, 3);
    path[0][0] ^= 0xff; // corrupt a sibling
    let proof = RekorProof {
        leaf_index: 3,
        tree_size: 8,
        inclusion_path: path,
        checkpoint_text: checkpoint,
        leaf_body: leaf.to_vec(),
    };
    let pol = policy(&witnesses, Vec::new());
    // computed root != checkpoint root -> binding failure
    assert!(verify_rekor_anchor(&proof, sha256(b"s"), 1, &pol).is_err());
}

// --- SCRAPI -----------------------------------------------------------

/// Encode a minimal RFC 9942 receipt: `Tag18 [ prot({395:{1:1}}),
/// unprot({396:{-1:[size,leaf,[bstrs]]}}), nil, sig ]`.
fn receipt_cbor(tree_size: u64, leaf: u64, path: &[[u8; 32]]) -> Vec<u8> {
    let mut prot = Vec::new();
    cbor_encode(
        &Cbor::Map(vec![(395, Cbor::Map(vec![(1, Cbor::Int(1))]))]),
        &mut prot,
    );
    let proof = Cbor::Arr(vec![
        Cbor::Int(tree_size as i64),
        Cbor::Int(leaf as i64),
        Cbor::Arr(path.iter().map(|h| Cbor::Bytes(h.to_vec())).collect()),
    ]);
    let unprot = Cbor::Map(vec![(396, Cbor::Map(vec![(-1, proof)]))]);
    let receipt = Cbor::Tag(
        18,
        Box::new(Cbor::Arr(vec![
            Cbor::Bytes(prot),
            unprot,
            Cbor::Nil,
            Cbor::Bytes(vec![0xaa; 64]),
        ])),
    );
    let mut out = Vec::new();
    cbor_encode(&receipt, &mut out);
    out
}

#[test]
fn scitt_201_sync_receipt() {
    let (path, _root, _) = rfc6962_tree(b"leaf", 3);
    let mut t = QueueTransport::default();
    t.responses.push_back(resp(201, &[], receipt_cbor(8, 3, &path)));
    let info = register_statement(&mut t, "https://scitt.example.com", b"\xd2\x83fake", 3, 30)
        .expect("issued");
    assert_eq!(info.tree_size, 8);
    assert_eq!(info.leaf_index, 3);
    assert_eq!(info.inclusion_path.len(), 3);
    assert_eq!(t.requests.len(), 1);
    assert_eq!(t.requests[0].2.as_deref(), Some("application/cose"));
}

#[test]
fn scitt_202_location_poll_flow() {
    let (path, _root, _) = rfc6962_tree(b"leaf", 3);
    let mut t = QueueTransport::default();
    t.responses.push_back(resp(
        202,
        &[("Location", "/entries/e-42"), ("Retry-After", "0")],
        Vec::new(),
    ));
    t.responses.push_back(resp(204, &[], Vec::new()));
    t.responses.push_back(resp(200, &[], receipt_cbor(8, 3, &path)));
    let info =
        register_statement(&mut t, "https://scitt.example.com", b"\xd2\x83fake", 4, 30).unwrap();
    assert_eq!(info.leaf_index, 3);
    assert_eq!(t.requests.len(), 3);
    assert_eq!(t.requests[1].0, Method::Get);
    assert!(t.requests[1].1.ends_with("/entries/e-42"));
    // wrong: 202 with no Location must fail
    let mut t2 = QueueTransport::default();
    t2.responses.push_back(resp(202, &[], Vec::new()));
    assert!(matches!(
        register_statement(&mut t2, "https://scitt.example.com", b"x", 3, 30),
        Err(AnchorError::Missing("Location"))
    ));
    // pending exhaustion -> Pending
    let mut t3 = QueueTransport::default();
    t3.responses.push_back(resp(202, &[("Location", "/entries/e")], Vec::new()));
    t3.responses.push_back(resp(204, &[], Vec::new()));
    t3.responses.push_back(resp(204, &[], Vec::new()));
    assert!(matches!(
        register_statement(&mut t3, "https://scitt.example.com", b"x", 2, 30),
        Err(AnchorError::Pending)
    ));
}

#[test]
fn scitt_receipt_and_keys_parsing() {
    // forged receipt: leaf_index >= tree_size rejected by kernel
    let forged = receipt_cbor(8, 8, &[]);
    assert!(validate_receipt_bytes(&forged).is_err());
    // truncated CBOR
    let (path, _root, _) = rfc6962_tree(b"leaf", 3);
    let mut good = receipt_cbor(8, 3, &path);
    good.truncate(good.len() - 5);
    assert!(validate_receipt_bytes(&good).is_err());

    let kid = sha256(b"tsa-key");
    let mut t = QueueTransport::default();
    t.responses.push_back(resp(
        200,
        &[],
        serde_json::json!({"keys":[{"kid":hex(&kid),"alg":-49,"issuer":"did:web:tsa.example"}]})
            .to_string()
            .into_bytes(),
    ));
    let keys = fetch_scitt_keys(&mut t, "https://scitt.example.com").unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].kid, kid);
    assert_eq!(keys[0].issuer, "did:web:tsa.example");
    // wrong alg rejects
    let mut t2 = QueueTransport::default();
    t2.responses.push_back(resp(
        200,
        &[],
        serde_json::json!({"keys":[{"kid":hex(&kid),"alg":-7,"issuer":"x"}]})
            .to_string()
            .into_bytes(),
    ));
    assert!(matches!(
        fetch_scitt_keys(&mut t2, "https://scitt.example.com"),
        Err(AnchorError::UnsupportedAlg)
    ));
}

#[test]
fn scitt_envelope_build_encode_decode() {
    let kid = sha256(b"tsa-key");
    let digest = sha256(b"session-payload");
    let env = build_hash_envelope("did:web:qorhub.example", "session-42", &kid, &digest, None)
        .expect("build");
    let cose = encode_envelope_cose(&env, &[0x5a; 3309]).unwrap();
    let decoded = decode_cose_structure(&cose).unwrap();
    // round-trips through the kernel validator
    let info = anchor_v2::validate_hash_envelope(&decoded).unwrap();
    assert_eq!(info.kid, kid);
    assert_eq!(info.payload_hash_sha256, digest);
    assert_eq!(info.iss, "did:web:qorhub.example");
    assert_eq!(info.sub, "session-42");

    // e2e: checkpoints + envelope + receipt -> verified anchor
    let (checkpoint, witnesses) = real_signed_checkpoint();
    let (path, _root, _) = rfc6962_tree(b"leaf", 3);
    let receipt_v = decode_cose_structure(&receipt_cbor(8, 3, &path)).unwrap();
    let anchor = AnchorDoc {
        session_root_sha256: sha256(b"qorhub-session-root"),
        anchored_epoch: 1_798_000_000,
        checkpoint_texts: Some(vec![checkpoint]),
        hash_envelope: Some(env),
        scitt_receipt: Some(receipt_v),
        rfc3161: None,
        ots: None,
        rail_b: None,
    };
    let pol = policy(&witnesses, vec![kid]);
    let summary = evaluate_scitt_anchor(&anchor, &pol).expect("scitt rail-A verified");
    assert!(summary.rail_a_ok);
    assert_eq!(
        anchor_v2::grade_chain_with_anchor(true, Some(&anchor), &pol, false),
        VerdictCode::VerifiedAnchoredPq
    );
    // untrusted kid fails the kid binding
    let pol_bad = policy(&witnesses, vec![sha256(b"other-key")]);
    assert!(evaluate_scitt_anchor(&anchor, &pol_bad).is_err());
}

// --- RFC 3161 TSA ------------------------------------------------------

fn tl(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    if content.len() < 0x80 {
        v.push(content.len() as u8);
    } else {
        let lb = content.len().to_be_bytes();
        let lb = &lb[lb.iter().position(|b| *b != 0).unwrap()..];
        v.push(0x80 | lb.len() as u8);
        v.extend_from_slice(lb);
    }
    v.extend_from_slice(content);
    v
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tl(0x30, &parts.concat())
}
fn set(parts: &[&[u8]]) -> Vec<u8> {
    tl(0x31, &parts.concat())
}
fn oid_b(dotted: &str) -> Vec<u8> {
    let nums: Vec<u64> = dotted.split('.').map(|s| s.parse().unwrap()).collect();
    let mut body = vec![(nums[0] * 40 + nums[1]) as u8];
    for &n in &nums[2..] {
        let mut enc = vec![(n & 0x7f) as u8];
        let mut n = n >> 7;
        while n > 0 {
            enc.push(((n & 0x7f) | 0x80) as u8);
            n >>= 7;
        }
        enc.reverse();
        body.extend_from_slice(&enc);
    }
    tl(0x06, &body)
}
fn int_b(v: u64) -> Vec<u8> {
    let mut b = v.to_be_bytes().to_vec();
    while b.len() > 1 && b[0] == 0 && b[1] < 0x80 {
        b.remove(0);
    }
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    tl(0x02, &b)
}
fn octet(b: &[u8]) -> Vec<u8> {
    tl(0x04, b)
}
fn alg_seq(oid: &str) -> Vec<u8> {
    seq(&[&oid_b(oid)])
}

/// Minimal TSA cert DER: TBS {v3, serial, alg, issuer, validity,
/// subject, SPKI(alg,pk), [3]{EKU}}.
fn tsa_cert(pk: &[u8; 32], with_eku: bool) -> Vec<u8> {
    let mut tbs = vec![
        tl(0xa0, &int_b(2)),                      // [0] version
        int_b(1),                                 // serial
        alg_seq("1.3.101.112"),                   // signature alg
        seq(&[]),                                 // issuer (empty)
        seq(&[&tl(0x17, b"260101000000Z"), &tl(0x17, b"300101000000Z")]), // validity
        seq(&[]),                                 // subject
        seq(&[&alg_seq("1.3.101.112"), &tl(0x03, &[&[0u8], &pk[..]].concat())]), // spki
    ];
    if with_eku {
        let ext = seq(&[
            &oid_b("2.5.29.37"),
            &octet(&seq(&[&oid_b("1.3.6.1.5.5.7.3.8")])),
        ]);
        tbs.push(tl(0xa3, &seq(&[&ext])));
    }
    seq(&[
        &seq(&tbs.iter().map(|v| v.as_slice()).collect::<Vec<_>>()),
        &alg_seq("1.3.101.112"),
        &tl(0x03, &[&[0u8][..], &[0xaa; 64][..]].concat()),
    ])
}

/// Build a TimeStampResp DER: status granted + ContentInfo{SignedData}
/// with one Ed25519-signed SignerInfo.
fn build_tsr(
    imprint: &[u8; 32],
    sk: &ed25519_dalek::SigningKey,
    cert_der: &[u8],
    flip_sig: bool,
    with_esscertidv2: bool,
    gen_time: &str,
) -> Vec<u8> {
    let policy_oid = oid_b("1.3.6.1.4.1.45519.1.1");
    let msg_imprint = seq(&[&alg_seq("2.16.840.1.101.3.4.2.1"), &octet(imprint)]);
    let tst = seq(&[
        &int_b(1),
        &policy_oid,
        &msg_imprint,
        &int_b(7),
        &tl(0x18, gen_time.as_bytes()),
    ]);
    // signedAttrs content (SET OF content — re-tagged 0x31 when signing)
    let mut attrs = seq(&[
        &oid_b("1.2.840.113549.1.9.4"),
        &set(&[&octet(&sha256(&tst))]),
    ]);
    if with_esscertidv2 {
        let ess = seq(&[&octet(&sha256(cert_der))]); // ESSCertIDv2: certHash only (default sha256)
        let scv2 = seq(&[
            &oid_b("1.2.840.113549.1.9.16.2.47"),
            &set(&[&seq(&[&seq(&[&ess])])]),
        ]);
        attrs.extend_from_slice(&scv2);
    }
    let mut msg = vec![0x31];
    msg.extend_from_slice(&tl(0x30, &attrs)[1..]); // SET tag + same len/content
    let mut sig = sk.sign(&msg).to_bytes().to_vec();
    if flip_sig {
        sig[10] ^= 0x01;
    }
    let signer_info = seq(&[
        &int_b(3),
        &seq(&[&seq(&[]), &int_b(1)]),   // sid issuerAndSerial
        &alg_seq("2.16.840.1.101.3.4.2.1"), // digestAlg
        &tl(0xa0, &attrs),               // [0] IMPLICIT signedAttrs
        &alg_seq("1.3.101.112"),         // signatureAlgorithm
        &octet(&sig),                    // signature
    ]);
    let signed_data = seq(&[
        &int_b(1),
        &set(&[&alg_seq("2.16.840.1.101.3.4.2.1")]),
        &seq(&[&oid_b("1.2.840.113549.1.7.1"), &tl(0xa0, &octet(&tst))]),
        &tl(0xa0, cert_der),             // [0] IMPLICIT certificates
        &set(&[&signer_info]),
    ]);
    let content_info = seq(&[&oid_b("1.2.840.113549.1.7.2"), &tl(0xa0, &signed_data)]);
    seq(&[&seq(&[&int_b(0)]), &content_info])
}

#[test]
fn rfc3161_tsa_verify_and_negatives() {
    let sk = ed25519_dalek::SigningKey::from_bytes(&[0x77u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let cert = tsa_cert(&pk, true);
    let digest = sha256(b"payload-to-timestamp");
    let now = 1_798_000_000u64;
    let tsr = build_tsr(&digest, &sk, &cert, false, true, "20261221120000Z");
    let ok = verify_timestamp_token(&tsr, &digest, now, &|_, _| false).expect("tsr verifies");
    assert_eq!(ok.message_imprint, digest);
    assert_eq!(ok.signer_cert_der, cert);

    // missing EKU -> reject
    let no_eku_cert = tsa_cert(&pk, false);
    let tsr_noeku = build_tsr(&digest, &sk, &no_eku_cert, false, true, "20261221120000Z");
    assert!(verify_timestamp_token(&tsr_noeku, &digest, now, &|_, _| false).is_err());
    // wrong imprint -> reject
    assert!(verify_timestamp_token(&tsr, &sha256(b"other"), now, &|_, _| false).is_err());
    // flipped signature byte -> reject
    let bad = build_tsr(&digest, &sk, &cert, true, true, "20261221120000Z");
    assert!(verify_timestamp_token(&bad, &digest, now, &|_, _| false).is_err());
    // missing ESSCertIDv2 -> reject
    let no_ess = build_tsr(&digest, &sk, &cert, false, false, "20261221120000Z");
    assert!(matches!(
        verify_timestamp_token(&no_ess, &digest, now, &|_, _| false),
        Err(AnchorError::Missing("ESSCertIDv2"))
    ));
    // revoked at genTime -> Revoked
    assert!(matches!(
        verify_timestamp_token(&tsr, &digest, now, &|_, _| true),
        Err(AnchorError::Revoked)
    ));
    // truncated DER -> reject
    let mut trunc = tsr.clone();
    trunc.truncate(tsr.len() / 2);
    assert!(verify_timestamp_token(&trunc, &digest, now, &|_, _| false).is_err());
    // future genTime -> reject
    let future = build_tsr(&digest, &sk, &cert, false, true, "20990101000000Z");
    assert!(verify_timestamp_token(&future, &digest, now, &|_, _| false).is_err());
}

// --- OpenTimestamps ----------------------------------------------------

fn varuint_bytes(v: u64) -> Vec<u8> {
    if v < 0xfd {
        vec![v as u8]
    } else if v <= 0xffff {
        let mut b = vec![0xfd];
        b.extend_from_slice(&(v as u16).to_le_bytes());
        b
    } else {
        let mut b = vec![0xfe];
        b.extend_from_slice(&(v as u32).to_le_bytes());
        b
    }
}
fn varbytes(b: &[u8]) -> Vec<u8> {
    let mut v = varuint_bytes(b.len() as u64);
    v.extend_from_slice(b);
    v
}

fn ots_proof(digest: &[u8; 32], sib1: &[u8; 32], sib2: &[u8; 32], height: u64) -> (Vec<u8>, [u8; 32]) {
    let mut msg = sib1.to_vec();
    msg.extend_from_slice(digest);
    msg.extend_from_slice(sib2);
    let root = sha256(&sha256(&msg));
    let mut proof = OTS_MAGIC.to_vec();
    proof.push(1u8);
    proof.extend_from_slice(&varbytes(&[0x08]));
    proof.extend_from_slice(&varbytes(digest));
    proof.push(0xf1);
    proof.extend_from_slice(&varbytes(sib1));
    proof.push(0xf0);
    proof.extend_from_slice(&varbytes(sib2));
    proof.push(0x08);
    proof.push(0x08);
    proof.push(0x00);
    proof.extend_from_slice(&varbytes(OTS_ATTEST_BITCOIN));
    let payload = varuint_bytes(height);
    proof.extend_from_slice(&varuint_bytes(payload.len() as u64));
    proof.extend_from_slice(&payload);
    (proof, root)
}

#[test]
fn ots_bitcoin_proof_and_negatives() {
    let digest = sha256(b"committed-file");
    let sib1 = sha256(b"left");
    let sib2 = sha256(b"right");
    let (proof, root) = ots_proof(&digest, &sib1, &sib2, 845_123);
    let mut header = [0u8; 80];
    let mut le = root;
    le.reverse();
    header[36..68].copy_from_slice(&le);
    let ok = verify_ots_proof(&proof, &header).expect("ots verifies");
    assert_eq!(ok.bitcoin_height, 845_123);
    assert_eq!(ok.merkle_root, root);
    assert_eq!(ok.file_digest, digest);

    // wrong header root -> reject
    let mut bad_header = header;
    bad_header[40] ^= 0x01;
    assert!(verify_ots_proof(&proof, &bad_header).is_err());
    // truncated proof -> reject
    assert!(verify_ots_proof(&proof[..proof.len() - 4], &header).is_err());
    // missing attestation -> reject (strip the whole tail: marker +
    // varbytes tag + varuint len + payload)
    let attest_len = 1 + varbytes(OTS_ATTEST_BITCOIN).len() + 1 + varuint_bytes(845_123).len();
    let mut stripped = proof.clone();
    stripped.truncate(proof.len() - attest_len);
    assert!(matches!(
        verify_ots_proof(&stripped, &header),
        Err(AnchorError::Missing("bitcoin attestation"))
    ));
    // unknown op (sha1 0x02) -> reject
    let mut bad_op = proof[..proof.len() - attest_len].to_vec();
    bad_op.push(0x02);
    assert!(matches!(
        verify_ots_proof(&bad_op, &header),
        Err(AnchorError::UnsupportedAlg)
    ));
}

// --- policy loader -----------------------------------------------------

#[test]
fn policy_fail_closed() {
    let (_checkpoint, witnesses) = real_signed_checkpoint();
    let kid = sha256(b"tsa-key");
    let witness_docs: Vec<serde_json::Value> = witnesses
        .iter()
        .map(|w| {
            serde_json::json!({
                "key_name": w.key_name,
                "sig_type": w.sig_type,
                "public_key_b64": b64_encode(&w.public_key),
                "key_id_hex": hex(&anchor_v2::compute_key_id(&w.key_name, w.sig_type, &w.public_key).unwrap())
            })
        })
        .collect();
    let doc = serde_json::json!({
        "schema": "qor.anchor_policy.v2",
        "policy_id": "pol-1",
        "quorum": "RailA",
        "trusted_c2sp_witnesses": witness_docs,
        "trusted_scitt_keys": [{"kid": hex(&kid), "alg": -49, "issuer": "did:web:tsa.example"}],
        "min_c2sp_cosignatures": 2,
        "rail_b_chain_ids": [],
        "equivocation_action": "REJECT",
        "split_view_action": "REJECT"
    });
    let p = load_policy_json(doc.to_string().as_bytes()).expect("policy parses");
    assert_eq!(p.witnesses.len(), 2);
    assert_eq!(p.trusted_scitt_kids, vec![kid]);
    // forged key_id -> Policy
    let mut bad = doc.clone();
    bad["trusted_c2sp_witnesses"][0]["key_id_hex"] = serde_json::json!("00000000");
    assert!(load_policy_json(bad.to_string().as_bytes()).is_err());
    // non-REJECT action -> Policy
    let mut bad2 = doc.clone();
    bad2["equivocation_action"] = serde_json::json!("LOG_ONLY");
    assert!(load_policy_json(bad2.to_string().as_bytes()).is_err());
    // trailing garbage / BOM -> Policy
    assert!(load_policy_json(b"\xef\xbb\xbf{}").is_err());
}

const OTS_MAGIC: &[u8] = b"\x89OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe6\xe8\x84\xf8\xf0";
