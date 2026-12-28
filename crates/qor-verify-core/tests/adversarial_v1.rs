//! Wave W5 (W5-SC-01): Rust backend driver for the `qor.adversarial.v1`
//! negative conformance corpus (36 vectors), measuring per-vector CPU and
//! heap allocation budgets.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use qor_verify_core::jcs::{canonicalize, parse_strict, Value};
use qor_verify_core::vectors_v2::evaluate_adversarial_all;

struct CountingAlloc;

static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

const CORPUS: &str = include_str!("../../../docs/specs/v2/vectors/adversarial.v1.json");

#[test]
fn w5_sc01_rust_adversarial_v1_corpus_passes_and_meets_budgets() {
    let root = parse_strict(CORPUS.as_bytes()).expect("parse corpus");
    let vecs = root
        .get("vectors")
        .and_then(Value::as_array)
        .expect("vectors array");
    assert!(vecs.len() >= 30, "expected >=30 adversarial vectors, got {}", vecs.len());

    let mut failures = Vec::new();
    let mut jsonl = String::new();

    for row in vecs {
        let single_doc = Value::Object(vec![
            (String::from("schema"), Value::String(String::from("qor.adversarial.v1"))),
            (String::from("vectors"), Value::Array(vec![row.clone()])),
        ]);
        let single_bytes = canonicalize(&single_doc);

        let mem_before = ALLOC_BYTES.load(Ordering::Relaxed);
        let t0 = Instant::now();
        let outcomes = evaluate_adversarial_all(&single_bytes)
            .expect("single-vector qor.adversarial.v1 evaluation must succeed");
        let cpu_us = t0.elapsed().as_micros() as u64;
        let mem_bytes = ALLOC_BYTES.load(Ordering::Relaxed).saturating_sub(mem_before) as u64;

        let o = &outcomes[0];
        if !o.passed {
            failures.push(format!(
                "{} ({}): got ({}, {}) want ({}, {})",
                o.id, o.name, o.verdict, o.error, o.expected_verdict, o.expected_error
            ));
        }
        // Miri interprets every instruction ~100x slower than native; keep
        // memory budget and outcome checks active under Miri without flaking
        // on wall-clock timing.
        #[cfg(not(miri))]
        assert!(
            cpu_us <= o.max_cpu_us,
            "{} exceeded cpu budget: {}us > {}us",
            o.id, cpu_us, o.max_cpu_us
        );
        assert!(
            mem_bytes <= o.max_mem_bytes,
            "{} exceeded mem budget: {}B > {}B",
            o.id, mem_bytes, o.max_mem_bytes
        );
        jsonl.push_str(&format!(
            r#"{{"backend":"rust","id":"{}","name":"{}","verdict":"{}","error":"{}","cpu_us":{},"mem_bytes":{}}}"#,
            o.id, o.name, o.verdict, o.error, cpu_us, mem_bytes
        ));
        jsonl.push('\n');
    }

    if let Ok(out_path) = std::env::var("QOR_ADVERSARIAL_OUT") {
        std::fs::write(&out_path, jsonl).expect("write QOR_ADVERSARIAL_OUT");
    }

    assert!(
        failures.is_empty(),
        "qor.adversarial.v1 failures ({}/{}):\n{}",
        failures.len(),
        vecs.len(),
        failures.join("\n")
    );
}
