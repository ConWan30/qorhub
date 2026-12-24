//! T-0294 Gate 1 executed RV64IM bare-metal parity runner.
//!
//! Built for `riscv64imac-unknown-none-elf` (with `-C target-feature=-c,-a`
//! and `rv64im_virt.ld`) and executed directly on `qemu-system-riscv64
//! -machine virt -nographic -bios none -m 256M -kernel <elf>`.
//!
//! Runs all 166 cases of `tests/phase4_parity/corpus_manifest.json` on the
//! real RV64IM CPU (112 conformance.v2 + 54 signed-replay SD-JWT fixtures),
//! computes output digests through `qor_rv64im_sha256` on the same target, writes
//! JSONL to the NS16550A UART (0x1000_0000), and terminates cleanly via the
//! SiFive test finisher (0x0010_0000).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use core::alloc::{GlobalAlloc, Layout};
use core::arch::global_asm;
use core::panic::PanicInfo;
use core::ptr;

use qor_verify_core::jcs::{decode_hex, parse_strict, Value};
use qor_verify_core::sd_jwt_v2::{verify_sd_jwt_v2, KbExpectations, SdJwtExpectations};
use qor_verify_core::vectors_v2::evaluate_all;
use qor_verify_core::AlgorithmId;
use qor_verify_rv64im::qor_rv64im_sha256;

const UART_THR: *mut u8 = 0x1000_0000 as *mut u8;
const SIFIVE_TEST: *mut u32 = 0x0010_0000 as *mut u32;
const FINISHER_PASS: u32 = 0x5555;
const FINISHER_FAIL: u32 = 0x3333;

// 96 MiB static bump arena in .bss (strictly inside this QEMU test runner).
const ARENA_BYTES: usize = 96 * 1024 * 1024;
#[repr(align(16))]
struct Arena([u8; ARENA_BYTES]);
static mut ARENA: Arena = Arena([0u8; ARENA_BYTES]);
static mut OFFSET: usize = 0;

struct BumpAlloc;

unsafe impl GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let size = layout.size();
        let cur = ptr::read(ptr::addr_of!(OFFSET));
        let mask = align - 1;
        let aligned = match cur.checked_add(mask) {
            Some(v) => v & !mask,
            None => return ptr::null_mut(),
        };
        let next = match aligned.checked_add(size) {
            Some(n) if n <= ARENA_BYTES => n,
            _ => return ptr::null_mut(),
        };
        ptr::write(ptr::addr_of_mut!(OFFSET), next);
        ptr::addr_of_mut!(ARENA.0).cast::<u8>().add(aligned)
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOC: BumpAlloc = BumpAlloc;

global_asm!(
    ".section .text.init",
    ".global _start",
    "_start:",
    "  la sp, _stack_top",
    "  la t0, __bss_start",
    "  la t1, __bss_end",
    "1:",
    "  bgeu t0, t1, 2f",
    "  sd zero, 0(t0)",
    "  addi t0, t0, 8",
    "  j 1b",
    "2:",
    "  call kmain",
    "3:",
    "  wfi",
    "  j 3b",
);

fn uart_write_str(s: &str) {
    for &b in s.as_bytes() {
        unsafe {
            ptr::write_volatile(UART_THR, b);
        }
    }
}

fn exit_qemu(code: u32) -> ! {
    unsafe {
        ptr::write_volatile(SIFIVE_TEST, code);
    }
    loop {}
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uart_write_str("RV64IM PANIC: ");
    if let Some(loc) = info.location() {
        uart_write_str(loc.file());
    }
    uart_write_str("\n");
    exit_qemu(FINISHER_FAIL);
}

const MANIFEST: &str =
    include_str!("../../../tests/phase4_parity/corpus_manifest.json");
const CONFORMANCE: &str =
    include_str!("../../../docs/specs/v2/vectors/conformance.v2.json");
const SIGNED_SDJWT: &str = include_str!(env!("PHASE4_PARITY_SDJWT"));
const TOOLCHAIN: &str = env!("PHASE4_PARITY_TOOLCHAIN");

fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn rv_sha256_hex(data: &[u8]) -> String {
    let mut out = [0u8; 32];
    let rc = unsafe { qor_rv64im_sha256(data.as_ptr(), data.len(), out.as_mut_ptr()) };
    if rc != 0 {
        panic!("qor_rv64im_sha256 failed");
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for b in out {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn eval_sdjwt_row(sv: &Value) -> String {
    let presentation = field(sv, "presentation");
    let alg_id = u16::try_from(
        sv.get("issuer_alg_id")
            .and_then(Value::as_int)
            .expect("issuer_alg_id"),
    )
    .expect("alg_id u16");
    let issuer_alg = AlgorithmId::from_u16(alg_id).expect("issuer_alg");
    let issuer_pk = decode_hex(field(sv, "issuer_pk_hex"), issuer_alg.pk_len())
        .expect("issuer_pk_hex");
    let kb_str = field(sv, "kb_json");
    let kb_owned = if kb_str.is_empty() {
        None
    } else {
        let kb_val = parse_strict(kb_str.as_bytes()).expect("kb_json");
        let holder_alg = AlgorithmId::from_u16(
            u16::try_from(
                kb_val
                    .get("holder_alg_id")
                    .and_then(Value::as_int)
                    .expect("holder_alg_id"),
            )
            .expect("holder_alg_id u16"),
        )
        .expect("holder_alg");
        let holder_pk = decode_hex(field(&kb_val, "holder_pk_hex"), holder_alg.pk_len())
            .expect("holder_pk_hex");
        Some((
            holder_alg,
            holder_pk,
            field(&kb_val, "holder_kid").to_string(),
            field(&kb_val, "aud").to_string(),
            field(&kb_val, "nonce").to_string(),
            kb_val.get("now").and_then(Value::as_int).expect("now"),
            kb_val
                .get("max_age_secs")
                .and_then(Value::as_int)
                .expect("max_age_secs"),
        ))
    };
    let kb = kb_owned
        .as_ref()
        .map(|(alg, pk, kid, aud, nonce, now, max_age)| KbExpectations {
            holder_alg: *alg,
            holder_pk: pk,
            holder_kid: kid,
            aud,
            nonce,
            now: *now,
            max_age_secs: *max_age,
        });
    let exp = SdJwtExpectations {
        issuer_alg,
        issuer_pk: &issuer_pk,
        kb,
    };
    match verify_sd_jwt_v2(presentation, &exp) {
        Ok(outcome) => outcome.code().to_string(),
        Err(err) => err.code().to_string(),
    }
}

#[no_mangle]
pub extern "C" fn kmain() -> ! {
    let manifest = parse_strict(MANIFEST.as_bytes()).expect("manifest parses");
    let corpus_sha = field(&manifest, "corpus_sha256").to_string();
    let cases = manifest
        .get("cases")
        .and_then(Value::as_array)
        .expect("manifest cases");

    let outcomes = evaluate_all(CONFORMANCE.as_bytes()).expect("evaluate_all");
    let sd_doc = parse_strict(SIGNED_SDJWT.as_bytes()).expect("sdjwt_signed_replay parses");
    let sd_vectors = sd_doc
        .get("vectors")
        .and_then(Value::as_array)
        .expect("sdjwt vectors");

    let header = format!(
        "{{\"backend\":\"rv64im\",\"corpus_sha256\":\"{corpus_sha}\",\
         \"execution\":\"qemu-system-riscv64 -machine virt (riscv64imac-unknown-none-elf)\",\
         \"toolchain\":\"{}\",\"type\":\"header\"}}\n",
        json_escape(TOOLCHAIN),
    );
    uart_write_str(&header);

    for case in cases {
        let case_id = field(case, "case_id");
        let input = field(case, "input_sha256");
        let expected = field(case, "expected_verdict");
        let source_name = field(case, "source_name");
        let verdict = if case_id.starts_with("conf:") {
            let o = outcomes
                .iter()
                .find(|o| o.name == source_name)
                .expect("outcome exists");
            o.actual.clone()
        } else if case_id.starts_with("sdjwt:") {
            let sv = sd_vectors
                .iter()
                .find(|v| field(v, "name") == source_name)
                .expect("sdjwt vector exists");
            eval_sdjwt_row(sv)
        } else {
            panic!("unknown case prefix");
        };
        if verdict != expected {
            uart_write_str(&format!(
                "MISMATCH {case_id}: got {verdict} != expected {expected}\n"
            ));
            exit_qemu(FINISHER_FAIL);
        }
        let digest = rv_sha256_hex(format!("{case_id}|{verdict}|{input}").as_bytes());
        let row = format!(
            "{{\"case_id\":\"{case_id}\",\"input_sha256\":\"{input}\",\
             \"output_sha256\":\"{digest}\",\"reason\":\"\",\
             \"status\":\"ok\",\"verdict\":\"{verdict}\"}}\n",
        );
        uart_write_str(&row);
    }

    exit_qemu(FINISHER_PASS);
}
