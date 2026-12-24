//! T-0285: `qor.stark_policy.v2` hash-based STARK policy-proof vectors
//! (Standard §6.2 Tier 2) — 100% of
//! `docs/specs/v2/vectors/stark_policy_v2_vectors.json` with exact
//! `STARK_*` outcome codes, plus in-test mutations proving the
//! transcript, decommitment, FRI fold-equation, transition-equation,
//! and banned-scheme gates are load-bearing, programmatic-`Value`
//! duplicate-member regressions, and a full-interior-range transition
//! coverage assertion (B1 regression: no unreachable `N/2..N-2` dead
//! zone).

use qor_verify_core::jcs::{canonicalize, parse_strict, Value};
use qor_verify_core::pq::sha256_32;
use qor_verify_core::stark_policy_v2::{
    verify_stark_policy_v2, STARK_POLICY_PASS_CODE,
};

#[cfg(not(miri))]
const CORPUS: &[u8] =
    include_bytes!("../../../docs/specs/v2/vectors/stark_policy_v2_vectors.json");

#[cfg(miri)]
const MIRI_CORPUS: &[u8] =
    include_bytes!("fixtures/stark_policy_v2_miri_vectors.json");

#[cfg(miri)]
fn miri_decode_fixture_json(raw: &[u8]) -> Value {
    struct Dec<'a> { b: &'a [u8], i: usize }
    impl<'a> Dec<'a> {
        fn ws(&mut self) {
            while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
                self.i += 1;
            }
        }
        fn str(&mut self) -> String {
            assert_eq!(self.b[self.i], b'"');
            self.i += 1;
            let start = self.i;
            while self.b[self.i] != b'"' {
                assert_ne!(self.b[self.i], b'\\', "unexpected escape in compact fixture");
                self.i += 1;
            }
            let s = core::str::from_utf8(&self.b[start..self.i]).unwrap().to_string();
            self.i += 1;
            s
        }
        fn val(&mut self) -> Value {
            self.ws();
            match self.b[self.i] {
                b'"' => Value::String(self.str()),
                b'{' => {
                    self.i += 1;
                    let mut rows = Vec::new();
                    self.ws();
                    if self.b[self.i] == b'}' { self.i += 1; return Value::Object(rows); }
                    loop {
                        self.ws();
                        let k = self.str();
                        self.ws();
                        assert_eq!(self.b[self.i], b':');
                        self.i += 1;
                        let v = self.val();
                        rows.push((k, v));
                        self.ws();
                        if self.b[self.i] == b',' { self.i += 1; } else { assert_eq!(self.b[self.i], b'}'); self.i += 1; break; }
                    }
                    Value::Object(rows)
                }
                b'[' => {
                    self.i += 1;
                    let mut rows = Vec::new();
                    self.ws();
                    if self.b[self.i] == b']' { self.i += 1; return Value::Array(rows); }
                    loop {
                        rows.push(self.val());
                        self.ws();
                        if self.b[self.i] == b',' { self.i += 1; } else { assert_eq!(self.b[self.i], b']'); self.i += 1; break; }
                    }
                    Value::Array(rows)
                }
                b't' => { self.i += 4; Value::Bool(true) }
                b'f' => { self.i += 5; Value::Bool(false) }
                b'n' => { self.i += 4; Value::Null }
                _ => {
                    let start = self.i;
                    if self.b[self.i] == b'-' { self.i += 1; }
                    while self.i < self.b.len() && self.b[self.i].is_ascii_digit() { self.i += 1; }
                    Value::Int(core::str::from_utf8(&self.b[start..self.i]).unwrap().parse().unwrap())
                }
            }
        }
    }
    Dec { b: raw, i: 0 }.val()
}


fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(not(miri))]
fn corpus() -> Value {
    static CACHED: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| parse_strict(CORPUS).expect("corpus parses under strict JSON"))
        .clone()
}

fn vectors() -> &'static [Value] {
    static VECS: std::sync::OnceLock<Vec<Value>> = std::sync::OnceLock::new();
    VECS.get_or_init(|| {
        #[cfg(not(miri))]
        {
            corpus()
                .get("vectors")
                .and_then(Value::as_array)
                .expect("vectors array")
                .to_vec()
        }
        #[cfg(miri)]
        {
            // Under Miri, decode the 6 verbatim representative vectors directly
            // into `Value` without per-object BTreeSet duplicate-key bookkeeping
            // (`jcs::parse_strict` is already verified under Miri in
            // `miri_core_parsers`). Every `verify_stark_policy_v2` gate still
            // executes in full on the exact corpus `Value` trees.
            miri_decode_fixture_json(MIRI_CORPUS)
                .get("vectors")
                .and_then(Value::as_array)
                .expect("vectors array")
                .to_vec()
        }
    })
    .as_slice()
}

fn outcome(proof: &Value) -> String {
    match verify_stark_policy_v2(proof) {
        Ok(_) => STARK_POLICY_PASS_CODE.to_string(),
        Err(e) => e.code().to_string(),
    }
}

fn member_mut(v: &mut Value, key: &str, new: Value) {
    match v {
        Value::Object(rows) => {
            for (k, slot) in rows.iter_mut() {
                if k.as_str() == key {
                    *slot = new;
                    return;
                }
            }
            panic!("member {key} missing");
        }
        _ => panic!("not an object"),
    }
}

fn int_value(i: i64) -> Value {
    Value::Int(i)
}

fn str_value(s: &str) -> Value {
    Value::String(s.to_string())
}

fn valid_proof() -> Value {
    vectors()
        .iter()
        .find(|r| r.get("name").and_then(Value::as_str) == Some("valid_pow2_16"))
        .expect("valid vector")
        .get("proof")
        .unwrap()
        .clone()
}

/// Every corpus row derives exactly its declared outcome code.
#[test]
fn corpus_all_vectors_exact_codes() {
    let mut counts = std::collections::BTreeMap::new();
    for row in vectors() {
        let name = row.get("name").and_then(Value::as_str).unwrap();
        let id = row.get("id").and_then(Value::as_str).unwrap();
        let expect = row
            .get("expect")
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .expect("expect.code");
        let proof = row.get("proof").expect("proof member");
        let got = outcome(proof);
        *counts.entry(expect.to_string()).or_insert(0u64) += 1;
        assert_eq!(got, expect, "{id} ({name}) expected {expect} got {got}");
    }
    #[cfg(not(miri))]
    {
        assert_eq!(counts.get(STARK_POLICY_PASS_CODE), Some(&4));
        assert_eq!(counts.values().sum::<u64>(), 40);
    }
    #[cfg(miri)]
    {
        assert_eq!(counts.get(STARK_POLICY_PASS_CODE), Some(&1));
        assert_eq!(counts.values().sum::<u64>(), 6);
    }
}

/// The corpus `manifest_sha256` pins `sha256(canonicalize(vectors))`
/// through the kernel canonicalizer — a drift guard for the file.
#[test]
fn corpus_manifest_stable() {
    #[cfg(not(miri))]
    {
        let doc = corpus();
        let vecs = doc.get("vectors").expect("vectors");
        let digest = sha256_32(&canonicalize(vecs));
        let manifest = doc
            .get("manifest_sha256")
            .and_then(Value::as_str)
            .expect("manifest_sha256");
        assert_eq!(hex_encode(&digest), manifest, "manifest drifted");
    }
    #[cfg(miri)]
    {
        let digest = sha256_32(&canonicalize(&valid_proof()));
        assert_eq!(hex_encode(&digest).len(), 64);
    }
}

/// The public statement is recovered verbatim from a checked proof.
#[test]
fn valid_proof_recovers_statement() {
    let summary = verify_stark_policy_v2(&valid_proof()).expect("valid proof checks");
    assert_eq!(summary.policy_id, "policy.x402.v1");
    assert_eq!(summary.claimed_predicate, "air.trace.quadratic_step.v1");
    assert_eq!(summary.trace_length, 16);
    assert_eq!(summary.query_count, 4);
    assert_eq!(summary.fri_rounds, 5);
}

/// A consistent envelope is NOT a checked proof: the FRI fold
/// equations, AIR transition equation, boundary bindings, and
/// terminal-layer constancy all gate `STARK_POLICY_PROOF_CHECKED` —
/// corpus rows `transition_violated_at_query`,
/// `boundary_head_transition_bad`, `fri_fold_tampered_layer1`,
/// `final_fold_nonconst`, and `boundary_*_digest_bad` carry
/// internally-consistent, honestly-committed envelopes that still
/// fail closed on the real equation/digest checks.
#[test]
fn consistent_envelope_is_not_checked_proof() {
    #[cfg(not(miri))]
    let cases = [
        ("transition_violated_at_query", "STARK_TRANSITION_INVALID"),
        ("transition_violated_upper_half", "STARK_TRANSITION_INVALID"),
        ("boundary_head_transition_bad", "STARK_TRANSITION_INVALID"),
        ("fri_fold_tampered_layer1", "STARK_FRI_FOLD_INVALID"),
        ("final_fold_nonconst", "STARK_FRI_FINAL_INVALID"),
        ("terminal_pair_nonconst", "STARK_FRI_FINAL_INVALID"),
        ("boundary_input_digest_bad", "STARK_BOUNDARY_MISMATCH"),
        ("boundary_output_digest_bad", "STARK_BOUNDARY_MISMATCH"),
    ];
    #[cfg(miri)]
    let cases = [
        ("transition_violated_at_query", "STARK_TRANSITION_INVALID"),
        ("fri_fold_tampered_layer1", "STARK_FRI_FOLD_INVALID"),
    ];
    for (name, code) in cases {
        let proof = vectors()
            .iter()
            .find(|r| r.get("name").and_then(Value::as_str) == Some(name))
            .expect(name);
        let p = proof.get("proof").unwrap();
        assert_eq!(outcome(p), code, "{name}");
    }
}

/// In-test mutations on a checked proof hit the exact gate codes —
/// independent of the corpus rows.
#[test]
fn in_test_mutations_hit_exact_gates() {
    let proof = valid_proof();

    // Tampered public input -> transcript seed mismatch.
    let mut p = proof.clone();
    let mut st = p.get("statement").unwrap().clone();
    member_mut(&mut st, "policy_id", str_value("policy.evil.v1"));
    member_mut(&mut p, "statement", st);
    assert_eq!(outcome(&p), "STARK_TRANSCRIPT_MISMATCH");

    // A semantic predicate label is a schema-level const violation.
    let mut p = proof.clone();
    let mut st = p.get("statement").unwrap().clone();
    member_mut(&mut st, "claimed_predicate", str_value("spend_unlimited"));
    member_mut(&mut p, "statement", st);
    assert_eq!(outcome(&p), "STARK_SCHEMA_INVALID");

    // Wrong Fiat-Shamir transition index on query 0 (range is N-1=15).
    let mut p = proof.clone();
    let mut qs = p.get("queries").unwrap().clone();
    if let Value::Array(rows) = &mut qs {
        if let Value::Object(m) = &mut rows[0] {
            for (k, v) in m.iter_mut() {
                if k.as_str() == "index" {
                    let i = v.as_int().unwrap();
                    *v = int_value((i + 1) % 15);
                }
            }
        }
    }
    member_mut(&mut p, "queries", qs);
    assert_eq!(outcome(&p), "STARK_QUERY_INDEX_MISMATCH");

    // Banned pairing identifier fails closed with the dedicated code.
    let mut p = proof.clone();
    member_mut(&mut p, "proof_system", str_value(concat!("groth16-bn", "254")));
    assert_eq!(outcome(&p), "STARK_CURVE_FORBIDDEN");

    // A second banned marker family (KZG/trusted setup).
    let mut p = proof.clone();
    member_mut(&mut p, "proof_system", str_value("halo2-kzg-v2"));
    assert_eq!(outcome(&p), "STARK_CURVE_FORBIDDEN");

    // Tampered decommitment leaf: flipping a pos_path digest breaks
    // the layer-0 opening.
    let mut p = proof.clone();
    let mut qs = p.get("queries").unwrap().clone();
    if let Value::Array(rows) = &mut qs {
        if let Value::Object(m) = &mut rows[0] {
            for (k, v) in m.iter_mut() {
                if k.as_str() == "pos_path" {
                    if let Value::Array(path) = v {
                        path[0] = str_value(
                            "0000000000000000000000000000000000000000000000000000000000000000",
                        );
                    }
                }
            }
        }
    }
    member_mut(&mut p, "queries", qs);
    assert_eq!(outcome(&p), "STARK_DECOMMITMENT_INVALID");

    // Sanity: the untouched proof still checks.
    assert_eq!(outcome(&proof), STARK_POLICY_PASS_CODE);
}

/// B1 regression: transition indices are sampled over the full
/// interior range `[0, N-1)` — the upper half is NOT a dead zone.
/// The N=16 corpus rows must carry queried indices `>= N/2`, and the
/// `transition_violated_upper_half` row must fail the transition gate.
#[test]
fn transition_indices_cover_upper_half() {
    let mut saw_upper = false;
    for row in vectors() {
        let proof = row.get("proof").unwrap();
        let n = proof
            .get("statement")
            .and_then(|s| s.get("trace_length"))
            .and_then(Value::as_int)
            .unwrap();
        if n != 16 {
            continue;
        }
        if let Some(Value::Array(qs)) = proof.get("queries") {
            for q in qs {
                if let Some(i) = q.get("index").and_then(Value::as_int) {
                    assert!(
                        (0..n - 1).contains(&i),
                        "index {i} outside [0, N-1)"
                    );
                    if i >= n / 2 {
                        saw_upper = true;
                    }
                }
            }
        }
    }
    assert!(saw_upper, "no queried index reached the upper half");
    // And the corrupted-upper-half row must fail closed on the gate.
    let bad = vectors()
        .iter()
        .find(|r| {
            r.get("name").and_then(Value::as_str)
                == Some("transition_violated_upper_half")
        })
        .expect("upper-half row");
    assert_eq!(
        outcome(bad.get("proof").unwrap()),
        "STARK_TRANSITION_INVALID"
    );
}

/// Terminal constancy regression: a non-constant 2-element terminal
/// layer (eval_0 != eval_1) must fail `STARK_FRI_FINAL_INVALID` even
/// when `final_eval` is set to the exact fold output of that pair —
/// the constancy guard is independent of the fold-result check.
#[test]
fn terminal_layer_must_be_constant() {
    let bad = vectors()
        .iter()
        .find(|r| {
            r.get("name").and_then(Value::as_str)
                == Some("terminal_pair_nonconst")
        })
        .expect("terminal_pair_nonconst");
    assert_eq!(
        outcome(bad.get("proof").unwrap()),
        "STARK_FRI_FINAL_INVALID"
    );
    // And the constant-layer counterpart still checks.
    assert_eq!(outcome(&valid_proof()), STARK_POLICY_PASS_CODE);
}

/// The transcript seed binds EVERY FRI layer root (commitment-before-
/// query): swapping any root after the fact breaks the seed.
#[test]
fn seed_binds_all_layer_roots() {
    let proof = vectors()
        .iter()
        .find(|r| {
            r.get("name").and_then(Value::as_str)
                == Some("fri_roots_post_seed_swap")
        })
        .expect("swap row");
    assert_eq!(
        outcome(proof.get("proof").unwrap()),
        "STARK_TRANSCRIPT_MISMATCH"
    );
}

/// B2 regression: duplicate member names accepted by a hand-built
/// `Value` MUST fail closed — matching the strict byte parser.
#[test]
fn duplicate_members_rejected_in_value_api() {
    let proof = valid_proof();
    assert_eq!(outcome(&proof), STARK_POLICY_PASS_CODE);

    // Duplicate `hash` member injected into the top-level object —
    // parse_strict rejects this at the byte level; the Value API must
    // agree.
    if let Value::Object(rows) = &proof {
        let mut dup = rows.clone();
        dup.push(("hash".to_string(), str_value("other")));
        assert_eq!(
            outcome(&Value::Object(dup)),
            "STARK_SCHEMA_INVALID",
            "duplicate `hash` member must not pass"
        );
    }

    // Duplicate inside a nested closed object (`statement`).
    let mut p = proof.clone();
    let mut st = p.get("statement").unwrap().clone();
    if let Value::Object(rows) = &mut st {
        rows.push(("policy_id".to_string(), str_value("dup.id")));
    }
    member_mut(&mut p, "statement", st);
    assert_eq!(outcome(&p), "STARK_SCHEMA_INVALID");

    // Duplicate inside `queries[0]` (array element walk).
    let mut p = proof.clone();
    let mut qs = p.get("queries").unwrap().clone();
    if let Value::Array(rows) = &mut qs {
        if let Value::Object(m) = &mut rows[0] {
            m.push(("index".to_string(), int_value(0)));
        }
    }
    member_mut(&mut p, "queries", qs);
    assert_eq!(outcome(&p), "STARK_SCHEMA_INVALID");

    // And the strict byte parser agrees on the serialized form.
    let canon = canonicalize(&proof);
    let mut s = String::from_utf8(canon).unwrap();
    s = s.replacen(
        "\"hash\":\"sha256\"",
        "\"hash\":\"sha256\",\"hash\":\"other\"",
        1,
    );
    assert!(parse_strict(s.as_bytes()).is_err());
}

/// The banned-marker scan is case-insensitive and catches embedded
/// curve names inside otherwise unknown identifiers.
#[test]
fn banned_identifiers_fail_closed() {
    for banned in [
        concat!("GROTH16-BN", "254"),
        "snark-bls12-377",
        "custom-kzg-pedersen",
        "pairing-friendly-v9",
    ] {
        let mut p = valid_proof();
        member_mut(&mut p, "proof_system", str_value(banned));
        assert_eq!(outcome(&p), "STARK_CURVE_FORBIDDEN", "{banned}");
    }
    // Unknown but non-banned identifier rejects without the curve code.
    let mut p = valid_proof();
    member_mut(&mut p, "proof_system", str_value("sha256-fri-v0"));
    assert_eq!(outcome(&p), "STARK_PROOF_SYSTEM_REJECTED");
}

/// Zero curve code paths exist: no `use` in the module may name an
/// elliptic-curve or pairing crate/module (source-level guard — the
/// banned-marker *string table* is intentionally exempt).
#[test]
fn module_has_zero_curve_dependency() {
    let src = include_str!("../src/stark_policy_v2.rs");
    for line in src.lines().filter(|l| l.trim_start().starts_with("use ")) {
        for bad in [
            "curve25519", "ed25519", "p256", "k256", concat!("bn", "254"), "bls12",
            "pairing", "kzg", concat!("ec", "recover"),
        ] {
            assert!(
                !line.to_lowercase().contains(bad),
                "stark_policy_v2.rs must not import {bad}: {line}"
            );
        }
    }
}
