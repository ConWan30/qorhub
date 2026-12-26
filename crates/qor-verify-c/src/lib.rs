//! Fail-closed, panic-safe C99 ABI (`libqor_core`) over `qor-verify-core`.
//!
//! Zero floating-point arithmetic; `unsafe` is strictly isolated to FFI pointer
//! validation, C-string allocation/deallocation, and byte-slice reads.
//! Build release artifacts with `--profile release-ffi` (`panic = "unwind"`) so
//! `catch_unwind` remains active across the C ABI boundary.

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use qor_verify_core::jcs::{canonicalize, decode_hex, parse_strict, Value};
use qor_verify_core::{verify_receipt_v0, verify_sidecar_v1, VerifyError};

/// Hard maximum input size enforced before creating any byte slice (16 MiB).
pub const QOR_MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;

static VERSION_CSTR: &[u8] = b"qor_core 0.1.0\0";

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QorStatus {
    Ok = 0,
    ErrNullArg = 1,
    ErrInvalidUtf8 = 2,
    ErrInvalidJson = 3,
    ErrVerifyFailed = 4,
    ErrInputTooLarge = 5,
    ErrPanic = 6,
}

fn obj(rows: Vec<(&str, Value)>) -> Value {
    Value::Object(rows.into_iter().map(|(k, v)| (String::from(k), v)).collect())
}

fn emit_canonical(value: &Value) -> String {
    String::from_utf8(canonicalize(value))
        .unwrap_or_else(|_| String::from("{\"error_code\":\"JSON_PARSE_ERROR\",\"ok\":false}"))
}

fn emit_error_json(code: &str) -> String {
    emit_canonical(&obj(vec![
        ("error_code", Value::String(String::from(code))),
        ("message", Value::String(String::from(code))),
        ("ok", Value::Bool(false)),
    ]))
}

/// v2 error rows match the wasm `error_value` shape byte-for-byte so the
/// rust/wasm/py/c99 projections emit identical bytes.
fn emit_error_json_v2(code: &str) -> String {
    emit_canonical(&obj(vec![
        ("code", Value::String(String::from(code))),
        ("ok", Value::Bool(false)),
    ]))
}

fn is_parse_error(err: &VerifyError) -> bool {
    matches!(
        err,
        VerifyError::BomForbidden
            | VerifyError::CrForbidden
            | VerifyError::DuplicateKey
            | VerifyError::FloatForbidden
            | VerifyError::IntOutOfRange
            | VerifyError::JsonParseError
            | VerifyError::NanOrInfinityForbidden
            | VerifyError::NegativeZeroForbidden
            | VerifyError::NonCanonicalBytes
            | VerifyError::ParseError
    )
}

/// Write a heap-allocated NUL-terminated string into `*out_json` and its byte length into `*out_len`.
///
/// # Safety
/// Caller must ensure `out_json` and `out_len` are valid, aligned, non-null writable pointers.
unsafe fn write_out_string(
    text: &str,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> bool {
    let bytes = text.as_bytes();
    let Ok(cstr) = CString::new(bytes) else {
        return false;
    };
    let len = bytes.len();
    let raw = cstr.into_raw();
    // SAFETY: Caller verified `out_json` and `out_len` are non-null writable pointers.
    unsafe {
        *out_json = raw;
        *out_len = len;
    }
    true
}

/// Read an optional NUL-terminated C string pointer into `Result<Option<&str>, QorStatus>`.
///
/// # Safety
/// If `ptr` is non-null, it must point to a valid NUL-terminated C string for lifetime `'a`.
unsafe fn read_optional_cstr<'a>(ptr: *const c_char) -> Result<Option<&'a str>, QorStatus> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: Caller ensures non-null `ptr` points to a NUL-terminated C string.
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| QorStatus::ErrInvalidUtf8)?;
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(s))
    }
}

/// Verify a `qor-receipt/v0` envelope against a caller-pinned referee Ed25519 pubkey.
///
/// Caller-pinned Ed25519 signers (`pinned_signers`, supplied here via `expected_pubkey_hex` for
/// the referee) are distinct from unpinned receipt-body player keys: `verified_signers` lists
/// every receipt role whose signature checked against the receipt payload, whereas only the
/// caller-pinned referee key establishes caller trust.
fn verify_receipt_v0_inner(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> (QorStatus, String) {
    if let Err(err) = parse_strict(json_str.as_bytes()) {
        return (QorStatus::ErrInvalidJson, emit_error_json(err.code()));
    }
    let Some(pin_hex) = expected_pubkey_hex else {
        return (
            QorStatus::ErrVerifyFailed,
            emit_error_json("PINNED_PUBKEY_REQUIRED"),
        );
    };
    let Some(pub_bytes) = decode_hex(pin_hex, 32) else {
        return (
            QorStatus::ErrVerifyFailed,
            emit_error_json("INVALID_PUBKEY_HEX"),
        );
    };
    let Ok(pub_arr): Result<[u8; 32], _> = pub_bytes.try_into() else {
        return (
            QorStatus::ErrVerifyFailed,
            emit_error_json("INVALID_PUBKEY_HEX"),
        );
    };

    match verify_receipt_v0(json_str.as_bytes(), Some(&pub_arr), &[]) {
        Ok(summary) => {
            let signers = Value::Array(
                summary
                    .verified_signers
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            );
            let out = obj(vec![
                ("match_id", Value::String(summary.match_id)),
                ("ok", Value::Bool(true)),
                (
                    "receipt_jcs_sha256",
                    Value::String(summary.receipt_jcs_sha256),
                ),
                ("schema", Value::String(summary.schema)),
                ("scope", Value::String(String::from("envelope_signatures_only"))),
                ("verified_signers", signers),
            ]);
            (QorStatus::Ok, emit_canonical(&out))
        }
        Err(err) => {
            let status = if is_parse_error(&err) {
                QorStatus::ErrInvalidJson
            } else {
                QorStatus::ErrVerifyFailed
            };
            (status, emit_error_json(err.code()))
        }
    }
}

fn verify_sidecar_v1_inner(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> (QorStatus, String) {
    let root = match parse_strict(json_str.as_bytes()) {
        Ok(v) => v,
        Err(err) => return (QorStatus::ErrInvalidJson, emit_error_json(err.code())),
    };

    // SHOULD-1: Require caller-pinned pubkey; never accept self-asserted pubkey as QOR_OK/PASS.
    let Some(pubkey_hex) = expected_pubkey_hex else {
        return (
            QorStatus::ErrVerifyFailed,
            emit_error_json("PINNED_PUBKEY_REQUIRED"),
        );
    };

    let Some(parent_sha) = root
        .get("parent_receipt_jcs_sha256")
        .and_then(Value::as_str)
    else {
        return (
            QorStatus::ErrVerifyFailed,
            emit_error_json(VerifyError::SidecarSchemaInvalid.code()),
        );
    };

    match verify_sidecar_v1(json_str, parent_sha, pubkey_hex) {
        Ok(summary) => {
            let summary_obj = obj(vec![
                ("abstain_count", Value::Int(i64::from(summary.abstain_count))),
                ("fail_count", Value::Int(i64::from(summary.fail_count))),
                ("key_id", Value::String(summary.key_id)),
                (
                    "not_scorable_count",
                    Value::Int(i64::from(summary.not_scorable_count)),
                ),
                (
                    "parent_receipt_jcs_sha256",
                    Value::String(summary.parent_receipt_jcs_sha256),
                ),
                ("pass_count", Value::Int(i64::from(summary.pass_count))),
                (
                    "sidecar_jcs_sha256",
                    Value::String(summary.sidecar_jcs_sha256),
                ),
                ("verdict", Value::String(String::from(summary.verdict.as_str()))),
            ]);
            let out = obj(vec![
                ("ok", Value::Bool(true)),
                ("summary", summary_obj),
                ("trust", Value::String(String::from("caller-pinned"))),
                ("verdict", Value::String(String::from(summary.verdict.as_str()))),
            ]);
            (QorStatus::Ok, emit_canonical(&out))
        }
        Err(err) => {
            let status = if is_parse_error(&err) {
                QorStatus::ErrInvalidJson
            } else {
                QorStatus::ErrVerifyFailed
            };
            (status, emit_error_json(err.code()))
        }
    }
}

/// Returns a static NUL-terminated version string. Caller must NOT free it.
#[no_mangle]
pub extern "C" fn qor_core_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

/// NULL-safe deallocator for strings returned in `*out_json`.
///
/// # Safety
/// `ptr` must either be NULL or a pointer previously returned via `out_json` by this library.
#[no_mangle]
pub unsafe extern "C" fn qor_core_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller ensures non-null `ptr` was allocated by `CString::into_raw` in this library.
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }));
}

/// Verify a strict JCS `qor-receipt/v0` JSON document via `qor-verify-core::verify_receipt_v0`.
/// Requires a caller-pinned 64-char lowercase hex Ed25519 referee pubkey (`expected_pubkey_hex`);
/// verifies envelope signatures only (`scope: "envelope_signatures_only"`).
///
/// # Safety
/// - `out_json` and `out_len` must be valid writable pointers (NULL returns `QOR_ERR_NULL_ARG`).
/// - `json_ptr` must be valid for `json_len` readable bytes (NULL or `json_len == 0` returns `QOR_ERR_NULL_ARG`).
/// - `expected_pubkey_hex`, if non-NULL, must point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn qor_verify_receipt_v0_json(
    json_ptr: *const u8,
    json_len: usize,
    expected_pubkey_hex: *const c_char,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        // SAFETY: Verified `out_json` and `out_len` are non-null writable pointers.
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        if json_ptr.is_null() || json_len == 0 {
            return QorStatus::ErrNullArg;
        }
        if json_len > QOR_MAX_INPUT_BYTES {
            return QorStatus::ErrInputTooLarge;
        }
        // SAFETY: `json_ptr` is non-null and `json_len` is bounded by `QOR_MAX_INPUT_BYTES`.
        let bytes = unsafe { std::slice::from_raw_parts(json_ptr, json_len) };
        let Ok(json_str) = std::str::from_utf8(bytes) else {
            return QorStatus::ErrInvalidUtf8;
        };
        // SAFETY: Caller ensures non-null `expected_pubkey_hex` is NUL-terminated.
        let pin = match unsafe { read_optional_cstr(expected_pubkey_hex) } {
            Ok(p) => p,
            Err(st) => return st,
        };
        let (status, payload) = verify_receipt_v0_inner(json_str, pin);
        // SAFETY: `out_json` and `out_len` verified non-null above.
        if !unsafe { write_out_string(&payload, out_json, out_len) } {
            return QorStatus::ErrPanic;
        }
        status
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}

/// Verify a `qortrio.sidecar.v1` JSON document via `qor-verify-core` over the C ABI.
/// Requires a caller-pinned `expected_pubkey_hex` (NULL or empty fails closed).
///
/// # Safety
/// - `out_json` and `out_len` must be valid writable pointers (NULL returns `QOR_ERR_NULL_ARG`).
/// - `json_ptr` must be valid for `json_len` readable bytes (NULL or `json_len == 0` returns `QOR_ERR_NULL_ARG`).
/// - `expected_pubkey_hex`, if non-NULL, must point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn qor_verify_sidecar_v1_json(
    json_ptr: *const u8,
    json_len: usize,
    expected_pubkey_hex: *const c_char,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        // SAFETY: Verified `out_json` and `out_len` are non-null writable pointers.
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        if json_ptr.is_null() || json_len == 0 {
            return QorStatus::ErrNullArg;
        }
        if json_len > QOR_MAX_INPUT_BYTES {
            return QorStatus::ErrInputTooLarge;
        }
        // SAFETY: `json_ptr` is non-null and `json_len` is bounded by `QOR_MAX_INPUT_BYTES`.
        let bytes = unsafe { std::slice::from_raw_parts(json_ptr, json_len) };
        let Ok(json_str) = std::str::from_utf8(bytes) else {
            return QorStatus::ErrInvalidUtf8;
        };
        // SAFETY: Caller ensures non-null `expected_pubkey_hex` is NUL-terminated.
        let pin = match unsafe { read_optional_cstr(expected_pubkey_hex) } {
            Ok(p) => p,
            Err(st) => return st,
        };
        let (status, payload) = verify_sidecar_v1_inner(json_str, pin);
        // SAFETY: `out_json` and `out_len` verified non-null above.
        if !unsafe { write_out_string(&payload, out_json, out_len) } {
            return QorStatus::ErrPanic;
        }
        status
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}

// ---- QorHub v2 kernel projections ----------------------------------------

use qor_verify_core::vectors_v2::evaluate_all;
use qor_verify_core::{
    canonicalize_v2_into, derive_verdict, merkle_root as merkle_root_v2_core,
    verify as verify_v2_core, AlgorithmId,
};

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

fn canonicalize_jcs_v2_inner(input: &str) -> (QorStatus, String) {
    let src = input.as_bytes();
    let mut out = vec![0u8; src.len() + 64];
    match canonicalize_v2_into(src, &mut out) {
        Ok(n) => match String::from_utf8(out[..n].to_vec()) {
            Ok(canonical) => (
                QorStatus::Ok,
                emit_canonical(&obj(vec![
                    ("canonical", Value::String(canonical)),
                    ("ok", Value::Bool(true)),
                ])),
            ),
            Err(_) => (
                QorStatus::ErrPanic,
                emit_error_json_v2(VerifyError::JsonParseError.code()),
            ),
        },
        Err(err) => {
            let status = if is_parse_error(&err) {
                QorStatus::ErrInvalidJson
            } else {
                QorStatus::ErrVerifyFailed
            };
            (status, emit_error_json_v2(err.code()))
        }
    }
}

fn verify_signature_v2_inner(
    alg_id: u16,
    pk_hex: &str,
    msg_hex: &str,
    ctx_hex: &str,
    sig_hex: &str,
) -> (QorStatus, String) {
    let Some(alg) = AlgorithmId::from_u16(alg_id) else {
        return (
            QorStatus::ErrVerifyFailed,
            emit_error_json_v2(VerifyError::BadKeyId.code()),
        );
    };
    let (Some(pk), Some(sig)) = (
        decode_hex(pk_hex, alg.pk_len()),
        decode_hex(sig_hex, alg.sig_len()),
    ) else {
        return (
            QorStatus::ErrVerifyFailed,
            emit_error_json_v2(VerifyError::BadKeyId.code()),
        );
    };
    if !msg_hex.len().is_multiple_of(2) || !ctx_hex.len().is_multiple_of(2) {
        return (
            QorStatus::ErrInvalidJson,
            emit_error_json_v2(VerifyError::NonCanonicalBytes.code()),
        );
    }
    let (Some(msg), Some(ctx)) = (
        decode_hex(msg_hex, msg_hex.len() / 2),
        decode_hex(ctx_hex, ctx_hex.len() / 2),
    ) else {
        return (
            QorStatus::ErrInvalidJson,
            emit_error_json_v2(VerifyError::NonCanonicalBytes.code()),
        );
    };
    match verify_v2_core(alg, &pk, &msg, &ctx, &sig) {
        Ok(()) => (
            QorStatus::Ok,
            emit_canonical(&obj(vec![("ok", Value::Bool(true))])),
        ),
        Err(err) => (QorStatus::ErrVerifyFailed, emit_error_json_v2(err.code())),
    }
}

fn derive_verdict_v2_inner(record_json: &str) -> (QorStatus, String) {
    let src = record_json.as_bytes();
    let mut canon = vec![0u8; src.len() + 64];
    let verdict = derive_verdict(src, &mut canon);
    (
        QorStatus::Ok,
        emit_canonical(&obj(vec![
            ("ok", Value::Bool(true)),
            ("verdict", Value::String(String::from(verdict.name()))),
        ])),
    )
}

fn merkle_root_v2_inner(leaves_json: &str) -> (QorStatus, String) {
    let value = match parse_strict(leaves_json.as_bytes()) {
        Ok(v) => v,
        Err(err) => return (QorStatus::ErrInvalidJson, emit_error_json_v2(err.code())),
    };
    let Some(rows) = value.as_array() else {
        return (
            QorStatus::ErrInvalidJson,
            emit_error_json_v2(VerifyError::SchemaError.code()),
        );
    };
    let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(h) = row.as_str() else {
            return (
                QorStatus::ErrInvalidJson,
                emit_error_json_v2(VerifyError::SchemaError.code()),
            );
        };
        let Some(b) = decode_hex(h, 32) else {
            return (
                QorStatus::ErrInvalidJson,
                emit_error_json_v2(VerifyError::NonCanonicalBytes.code()),
            );
        };
        let Ok(arr): Result<[u8; 32], _> = b.as_slice().try_into() else {
            return (
                QorStatus::ErrInvalidJson,
                emit_error_json_v2(VerifyError::NonCanonicalBytes.code()),
            );
        };
        leaves.push(arr);
    }
    match merkle_root_v2_core(&leaves) {
        Ok(root) => (
            QorStatus::Ok,
            emit_canonical(&obj(vec![
                ("ok", Value::Bool(true)),
                ("root", Value::String(hex_encode(&root))),
            ])),
        ),
        Err(err) => (QorStatus::ErrVerifyFailed, emit_error_json_v2(err.code())),
    }
}

fn evaluate_vector_v2_inner(name: &str, corpus_json: &str) -> (QorStatus, String) {
    match evaluate_all(corpus_json.as_bytes()) {
        Ok(outcomes) => {
            for o in &outcomes {
                if o.name == name || o.id == name {
                    return (
                        QorStatus::Ok,
                        emit_canonical(&obj(vec![
                            ("actual", Value::String(o.actual.clone())),
                            ("category", Value::String(o.category.clone())),
                            ("expected", Value::String(o.expected.clone())),
                            ("id", Value::String(o.id.clone())),
                            ("name", Value::String(o.name.clone())),
                            ("ok", Value::Bool(true)),
                            ("pass", Value::Bool(o.pass)),
                        ])),
                    );
                }
            }
            (
                QorStatus::ErrVerifyFailed,
                emit_error_json_v2(VerifyError::SchemaError.code()),
            )
        }
        Err(err) => {
            let status = if is_parse_error(&err) {
                QorStatus::ErrInvalidJson
            } else {
                QorStatus::ErrVerifyFailed
            };
            (status, emit_error_json_v2(err.code()))
        }
    }
}

fn run_conformance_vectors_v2_inner(corpus_json: &str) -> (QorStatus, String) {
    match evaluate_all(corpus_json.as_bytes()) {
        Ok(outcomes) => {
            let total = outcomes.len();
            let passed = outcomes.iter().filter(|o| o.pass).count();
            let failed = total.saturating_sub(passed);
            let ok = total != 0 && failed == 0;
            let mut digest_src = String::new();
            for o in &outcomes {
                digest_src.push_str(&o.id);
                digest_src.push(':');
                digest_src.push_str(&o.actual);
                digest_src.push('\n');
            }
            let mut rows = vec![
                (
                    "digest",
                    Value::String(qor_verify_core::jcs::sha256_hex(digest_src.as_bytes())),
                ),
                (
                    "failed",
                    Value::Int(i64::try_from(failed).unwrap_or(i64::MAX)),
                ),
                ("ok", Value::Bool(ok)),
                (
                    "passed",
                    Value::Int(i64::try_from(passed).unwrap_or(i64::MAX)),
                ),
                ("skipped", Value::Int(0)),
                (
                    "total",
                    Value::Int(i64::try_from(total).unwrap_or(i64::MAX)),
                ),
            ];
            if total == 0 {
                rows.push(("code", Value::String("CONTRACT_SCHEMA_INVALID".into())));
            } else if failed != 0 {
                rows.push(("code", Value::String("VECTORS_MISMATCH".into())));
            }
            (QorStatus::Ok, emit_canonical(&obj(rows)))
        }
        Err(err) => {
            let status = if is_parse_error(&err) {
                QorStatus::ErrInvalidJson
            } else {
                QorStatus::ErrVerifyFailed
            };
            (status, emit_error_json_v2(err.code()))
        }
    }
}

/// Read a `(ptr, len)` input as UTF-8 with the shared size/null guards.
///
/// # Safety
/// `ptr` must be valid for `len` readable bytes; `len <= QOR_MAX_INPUT_BYTES`.
unsafe fn read_input<'a>(ptr: *const u8, len: usize) -> Result<&'a str, QorStatus> {
    if ptr.is_null() || len == 0 {
        return Err(QorStatus::ErrNullArg);
    }
    if len > QOR_MAX_INPUT_BYTES {
        return Err(QorStatus::ErrInputTooLarge);
    }
    // SAFETY: `ptr` non-null and `len` bounded above.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes).map_err(|_| QorStatus::ErrInvalidUtf8)
}

/// `read_input` variant that accepts an empty (zero-length) string for the
/// wire-empty `ctx` policy.
///
/// # Safety
/// Same as `read_input`; `ptr` may be NULL iff `len == 0`.
unsafe fn read_input_allow_empty<'a>(
    ptr: *const u8,
    len: usize,
) -> Result<&'a str, QorStatus> {
    if len == 0 {
        return Ok("");
    }
    unsafe { read_input(ptr, len) }
}

/// Emit `(status, json)` through the shared out-param contract.
///
/// # Safety
/// `out_json`/`out_len` must be valid writable pointers.
unsafe fn emit_pair(
    pair: (QorStatus, String),
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let (status, payload) = pair;
    // SAFETY: `out_json` and `out_len` verified non-null by the caller.
    if !unsafe { write_out_string(&payload, out_json, out_len) } {
        return QorStatus::ErrPanic;
    }
    status
}

/// Canonicalize strict Qor-JCS-v2 over the C ABI; identical output bytes to
/// the wasm `canonicalize_jcs_v2` entrypoint.
///
/// # Safety
/// Standard `libqor_core` out-param contract; inputs are `(ptr, len)` UTF-8.
#[no_mangle]
pub unsafe extern "C" fn qor_canonicalize_jcs_v2(
    input_ptr: *const u8,
    input_len: usize,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        // SAFETY: verified non-null writable pointers.
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        let input = match unsafe { read_input(input_ptr, input_len) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        // SAFETY: out params verified above.
        unsafe { emit_pair(canonicalize_jcs_v2_inner(input), out_json, out_len) }
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}

/// AlgorithmId signature verification over the C ABI. `alg_id` is the
/// registry `u16`; `pk`/`msg`/`ctx`/`sig` are hex-encoded `(ptr, len)` text.
///
/// # Safety
/// Standard `libqor_core` out-param contract.
#[no_mangle]
pub unsafe extern "C" fn qor_verify_signature_v2(
    alg_id: u16,
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        let (pk, msg, ctx, sig) = match (
            unsafe { read_input(pk_ptr, pk_len) },
            unsafe { read_input(msg_ptr, msg_len) },
            unsafe { read_input_allow_empty(ctx_ptr, ctx_len) },
            unsafe { read_input(sig_ptr, sig_len) },
        ) {
            (Ok(a), Ok(b), Ok(c), Ok(d)) => (a, b, c, d),
            (Err(st), _, _, _)
            | (_, Err(st), _, _)
            | (_, _, Err(st), _)
            | (_, _, _, Err(st)) => return st,
        };
        unsafe {
            emit_pair(
                verify_signature_v2_inner(alg_id, pk, msg, ctx, sig),
                out_json,
                out_len,
            )
        }
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}

/// Graded `qor.verdict.v2` derivation over the C ABI.
///
/// # Safety
/// Standard `libqor_core` out-param contract.
#[no_mangle]
pub unsafe extern "C" fn qor_derive_verdict_v2(
    record_ptr: *const u8,
    record_len: usize,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        let record = match unsafe { read_input(record_ptr, record_len) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        unsafe { emit_pair(derive_verdict_v2_inner(record), out_json, out_len) }
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}

/// RFC 6962 Merkle root over a JSON array of hex leaf digests.
///
/// # Safety
/// Standard `libqor_core` out-param contract.
#[no_mangle]
pub unsafe extern "C" fn qor_merkle_root_v2(
    leaves_ptr: *const u8,
    leaves_len: usize,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        let leaves = match unsafe { read_input(leaves_ptr, leaves_len) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        unsafe { emit_pair(merkle_root_v2_inner(leaves), out_json, out_len) }
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}

/// Evaluate one named `conformance.v2` vector and return its outcome row.
///
/// # Safety
/// Standard `libqor_core` out-param contract; `name` may be empty.
#[no_mangle]
pub unsafe extern "C" fn qor_evaluate_vector_v2(
    name_ptr: *const u8,
    name_len: usize,
    corpus_ptr: *const u8,
    corpus_len: usize,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        let (name, corpus) = match (
            unsafe { read_input(name_ptr, name_len) },
            unsafe { read_input(corpus_ptr, corpus_len) },
        ) {
            (Ok(n), Ok(c)) => (n, c),
            (Err(st), _) | (_, Err(st)) => return st,
        };
        unsafe { emit_pair(evaluate_vector_v2_inner(name, corpus), out_json, out_len) }
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}

/// Run a `qorhub.vectors.v0` document — same digest/counts JSON as the wasm
/// `run_conformance_vectors` entrypoint.
///
/// # Safety
/// Standard `libqor_core` out-param contract.
#[no_mangle]
pub unsafe extern "C" fn qor_run_conformance_vectors(
    corpus_ptr: *const u8,
    corpus_len: usize,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        let corpus = match unsafe { read_input(corpus_ptr, corpus_len) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        let pair = match qor_verify_core::vectors::run_vector_document(corpus.as_bytes()) {
            Ok((result_bytes, passed, total)) => {
                let failed = total.saturating_sub(passed);
                let ok = total != 0 && failed == 0;
                let mut rows = vec![
                    (
                        "digest",
                        Value::String(qor_verify_core::jcs::sha256_hex(&result_bytes)),
                    ),
                    (
                        "failed",
                        Value::Int(i64::try_from(failed).unwrap_or(i64::MAX)),
                    ),
                    ("ok", Value::Bool(ok)),
                    (
                        "passed",
                        Value::Int(i64::try_from(passed).unwrap_or(i64::MAX)),
                    ),
                    (
                        "total",
                        Value::Int(i64::try_from(total).unwrap_or(i64::MAX)),
                    ),
                ];
                if total == 0 {
                    rows.push(("code", Value::String("CONTRACT_SCHEMA_INVALID".into())));
                } else if failed != 0 {
                    rows.push(("code", Value::String("VECTORS_MISMATCH".into())));
                }
                (QorStatus::Ok, emit_canonical(&obj(rows)))
            }
            Err(err) => {
                let status = if is_parse_error(&err) {
                    QorStatus::ErrInvalidJson
                } else {
                    QorStatus::ErrVerifyFailed
                };
                (status, emit_error_json(err.code()))
            }
        };
        unsafe { emit_pair(pair, out_json, out_len) }
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}

/// Evaluate every `conformance.v2` vector; returns digest/counts identical
/// to the wasm `run_conformance_vectors_v2` entrypoint.
///
/// # Safety
/// Standard `libqor_core` out-param contract.
#[no_mangle]
pub unsafe extern "C" fn qor_run_conformance_vectors_v2(
    corpus_ptr: *const u8,
    corpus_len: usize,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        let corpus = match unsafe { read_input(corpus_ptr, corpus_len) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        unsafe { emit_pair(run_conformance_vectors_v2_inner(corpus), out_json, out_len) }
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}

fn run_adversarial_vectors_v1_inner(corpus: &str) -> (QorStatus, String) {
    use qor_verify_core::{canonicalize, Value};
    match qor_verify_core::vectors_v2::evaluate_adversarial_all(corpus.as_bytes()) {
        Ok(outcomes) => {
            let mut rows = Vec::with_capacity(outcomes.len());
            let mut passed = 0i64;
            for o in outcomes {
                if o.passed {
                    passed += 1;
                }
                rows.push(Value::Object(vec![
                    (String::from("category"), Value::String(o.category)),
                    (String::from("error"), Value::String(o.error)),
                    (String::from("expected_error"), Value::String(o.expected_error)),
                    (String::from("expected_verdict"), Value::String(o.expected_verdict)),
                    (String::from("id"), Value::String(o.id)),
                    (String::from("max_cpu_us"), Value::Int(o.max_cpu_us as i64)),
                    (String::from("max_mem_bytes"), Value::Int(o.max_mem_bytes as i64)),
                    (String::from("name"), Value::String(o.name)),
                    (String::from("passed"), Value::Bool(o.passed)),
                    (String::from("verdict"), Value::String(o.verdict)),
                ]));
            }
            let total = rows.len() as i64;
            let ok = passed == total;
            let doc = Value::Object(vec![
                (String::from("ok"), Value::Bool(ok)),
                (String::from("passed"), Value::Int(passed)),
                (String::from("results"), Value::Array(rows)),
                (String::from("schema"), Value::String(String::from("qor.adversarial.v1"))),
                (String::from("total"), Value::Int(total)),
            ]);
            let json = String::from_utf8(canonicalize(&doc)).unwrap_or_default();
            let status = if ok { QorStatus::Ok } else { QorStatus::ErrVerifyFailed };
            (status, json)
        }
        Err(e) => {
            let doc = Value::Object(vec![
                (String::from("error"), Value::String(String::from(e.code()))),
                (String::from("ok"), Value::Bool(false)),
            ]);
            let json = String::from_utf8(canonicalize(&doc)).unwrap_or_default();
            (QorStatus::ErrVerifyFailed, json)
        }
    }
}

/// Evaluate every negative conformance vector in a `qor.adversarial.v1` corpus.
///
/// # Safety
/// `corpus_ptr` must be valid for `corpus_len` bytes, and `out_json`/`out_len` must be valid writable pointers.
#[no_mangle]
pub unsafe extern "C" fn qor_run_adversarial_vectors_v1(
    corpus_ptr: *const u8,
    corpus_len: usize,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        let corpus = match unsafe { read_input(corpus_ptr, corpus_len) } {
            Ok(s) => s,
            Err(st) => return st,
        };
        unsafe { emit_pair(run_adversarial_vectors_v1_inner(corpus), out_json, out_len) }
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}

struct KbOwnedC {
    holder_alg: qor_verify_core::AlgorithmId,
    holder_pk: Vec<u8>,
    holder_kid: String,
    aud: String,
    nonce: String,
    now: i64,
    max_age_secs: i64,
}

fn parse_kb_owned_c(kb_json: &str) -> Result<KbOwnedC, &'static str> {
    let parsed = parse_strict(kb_json.as_bytes()).map_err(|err| err.code())?;
    let holder_alg = parsed
        .get("holder_alg_id")
        .and_then(Value::as_int)
        .and_then(|id| u16::try_from(id).ok())
        .and_then(qor_verify_core::AlgorithmId::from_u16)
        .ok_or_else(|| VerifyError::BadKeyId.code())?;
    let holder_pk = parsed
        .get("holder_pk_hex")
        .and_then(Value::as_str)
        .and_then(|pk_hex| decode_hex(pk_hex, holder_alg.pk_len()))
        .ok_or_else(|| VerifyError::BadKeyId.code())?;
    let (Some(holder_kid), Some(aud), Some(nonce), Some(now), Some(max_age_secs)) = (
        parsed.get("holder_kid").and_then(Value::as_str),
        parsed.get("aud").and_then(Value::as_str),
        parsed.get("nonce").and_then(Value::as_str),
        parsed.get("now").and_then(Value::as_int),
        parsed.get("max_age_secs").and_then(Value::as_int),
    ) else {
        return Err(VerifyError::SchemaError.code());
    };
    Ok(KbOwnedC {
        holder_alg,
        holder_pk,
        holder_kid: holder_kid.to_string(),
        aud: aud.to_string(),
        nonce: nonce.to_string(),
        now,
        max_age_secs,
    })
}

fn verify_sd_jwt_v2_inner(
    presentation: &str,
    issuer_alg_id: u16,
    issuer_pk_hex: &str,
    kb_json: &str,
) -> (QorStatus, String) {
    let Some(issuer_alg) = qor_verify_core::AlgorithmId::from_u16(issuer_alg_id) else {
        return (
            QorStatus::ErrVerifyFailed,
            emit_error_json_v2(VerifyError::BadKeyId.code()),
        );
    };
    let Some(issuer_pk) = decode_hex(issuer_pk_hex, issuer_alg.pk_len()) else {
        return (
            QorStatus::ErrVerifyFailed,
            emit_error_json_v2(VerifyError::BadKeyId.code()),
        );
    };
    let kb_owned = if kb_json.is_empty() {
        None
    } else {
        match parse_kb_owned_c(kb_json) {
            Ok(owned) => Some(owned),
            Err(code) => return (QorStatus::ErrVerifyFailed, emit_error_json_v2(code)),
        }
    };
    let kb = kb_owned
        .as_ref()
        .map(|owned| qor_verify_core::KbExpectations {
            holder_alg: owned.holder_alg,
            holder_pk: &owned.holder_pk,
            holder_kid: &owned.holder_kid,
            aud: &owned.aud,
            nonce: &owned.nonce,
            now: owned.now,
            max_age_secs: owned.max_age_secs,
        });
    let expectations = qor_verify_core::SdJwtExpectations {
        issuer_alg,
        issuer_pk: &issuer_pk,
        kb,
    };
    match qor_verify_core::verify_sd_jwt_v2(presentation, &expectations) {
        Ok(outcome) => {
            let code = outcome.code();
            let disclosed = i64::try_from(outcome.disclosed).unwrap_or(i64::MAX);
            let kb_checked = outcome.kb_checked;
            (
                QorStatus::Ok,
                emit_canonical(&obj(vec![
                    ("claims", outcome.claims),
                    ("code", Value::String(code.into())),
                    ("disclosed", Value::Int(disclosed)),
                    ("kb_checked", Value::Bool(kb_checked)),
                    ("ok", Value::Bool(true)),
                ])),
            )
        }
        Err(err) => (
            QorStatus::ErrVerifyFailed,
            emit_error_json_v2(err.code()),
        ),
    }
}

/// RFC 9901 SD-JWT selective-disclosure check over the C ABI; outputs match
/// `qor-verify-wasm::verify_sd_jwt_v2` canonical JSON byte-for-byte.
///
/// # Safety
/// Standard `libqor_core` out-param contract; `kb_ptr` may be NULL iff `kb_len == 0`.
#[no_mangle]
pub unsafe extern "C" fn qor_verify_sd_jwt_v2(
    presentation_ptr: *const u8,
    presentation_len: usize,
    issuer_alg_id: u16,
    issuer_pk_hex_ptr: *const u8,
    issuer_pk_hex_len: usize,
    kb_json_ptr: *const u8,
    kb_json_len: usize,
    out_json: *mut *mut c_char,
    out_len: *mut usize,
) -> QorStatus {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if out_json.is_null() || out_len.is_null() {
            return QorStatus::ErrNullArg;
        }
        unsafe {
            *out_json = ptr::null_mut();
            *out_len = 0;
        }
        let (presentation, issuer_pk_hex, kb_json) = match (
            unsafe { read_input_allow_empty(presentation_ptr, presentation_len) },
            unsafe { read_input(issuer_pk_hex_ptr, issuer_pk_hex_len) },
            unsafe { read_input_allow_empty(kb_json_ptr, kb_json_len) },
        ) {
            (Ok(a), Ok(b), Ok(c)) => (a, b, c),
            (Err(st), _, _) | (_, Err(st), _) | (_, _, Err(st)) => return st,
        };
        unsafe {
            emit_pair(
                verify_sd_jwt_v2_inner(presentation, issuer_alg_id, issuer_pk_hex, kb_json),
                out_json,
                out_len,
            )
        }
    }));
    result.unwrap_or(QorStatus::ErrPanic)
}
