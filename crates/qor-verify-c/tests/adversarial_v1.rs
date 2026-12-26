//! Wave W5 (W5-SC-01): C99 FFI backend driver for `qor.adversarial.v1` (36 vectors),
//! measuring per-vector CPU and heap allocation budgets.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::c_char;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use qor_core::{qor_core_free_string, qor_run_adversarial_vectors_v1, QorStatus};
use qor_verify_core::jcs::{canonicalize, parse_strict, Value};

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
fn w5_sc01_c99_adversarial_v1_corpus_passes() {
    let root = parse_strict(CORPUS.as_bytes()).expect("parse corpus");
    let vecs = root
        .get("vectors")
        .and_then(Value::as_array)
        .expect("vectors array");
    assert!(vecs.len() >= 30);

    let mut jsonl = String::new();
    for row in vecs {
        let single_doc = Value::Object(vec![
            (String::from("schema"), Value::String(String::from("qor.adversarial.v1"))),
            (String::from("vectors"), Value::Array(vec![row.clone()])),
        ]);
        let single_bytes = canonicalize(&single_doc);

        let mut out_ptr: *mut c_char = ptr::null_mut();
        let mut out_len: usize = 0;
        let mem_before = ALLOC_BYTES.load(Ordering::Relaxed);
        let t0 = Instant::now();
        let status = unsafe {
            qor_run_adversarial_vectors_v1(
                single_bytes.as_ptr(),
                single_bytes.len(),
                &mut out_ptr,
                &mut out_len,
            )
        };
        let cpu_us = t0.elapsed().as_micros() as u64;
        let mem_bytes = ALLOC_BYTES.load(Ordering::Relaxed).saturating_sub(mem_before) as u64;
        assert_eq!(status, QorStatus::Ok, "C99 adversarial vector returned {status:?}");
        assert!(!out_ptr.is_null());

        let bytes = unsafe { std::slice::from_raw_parts(out_ptr as *const u8, out_len) };
        let text = std::str::from_utf8(bytes).expect("valid utf-8").to_string();
        unsafe { qor_core_free_string(out_ptr) };

        let doc = parse_strict(text.as_bytes()).expect("parse C99 output");
        assert_eq!(doc.get("ok"), Some(&Value::Bool(true)));
        let results = doc.get("results").and_then(Value::as_array).expect("results array");
        let r = &results[0];
        let id = r.get("id").and_then(Value::as_str).unwrap();
        let name = r.get("name").and_then(Value::as_str).unwrap();
        let verdict = r.get("verdict").and_then(Value::as_str).unwrap();
        let error = r.get("error").and_then(Value::as_str).unwrap();
        let max_cpu = r.get("max_cpu_us").and_then(Value::as_int).unwrap_or(50_000) as u64;
        let max_mem = r.get("max_mem_bytes").and_then(Value::as_int).unwrap_or(1_048_576) as u64;
        assert!(cpu_us <= max_cpu, "{id} cpu budget exceeded: {cpu_us}us > {max_cpu}us");
        assert!(mem_bytes <= max_mem, "{id} mem budget exceeded: {mem_bytes}B > {max_mem}B");
        jsonl.push_str(&format!(
            r#"{{"backend":"c99","id":"{id}","name":"{name}","verdict":"{verdict}","error":"{error}","cpu_us":{cpu_us},"mem_bytes":{mem_bytes}}}"#
        ));
        jsonl.push('\n');
    }
    if let Ok(out_path) = std::env::var("QOR_ADVERSARIAL_OUT") {
        std::fs::write(&out_path, jsonl).expect("write QOR_ADVERSARIAL_OUT");
    }
}
