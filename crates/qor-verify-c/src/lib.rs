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
    // SAFETY: Caller guarantees non-null `ptr` points to a NUL-terminated C string.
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
        // SAFETY: Caller guarantees non-null `ptr` was allocated by `CString::into_raw` in this library.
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
        // SAFETY: Caller guarantees non-null `expected_pubkey_hex` is NUL-terminated.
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
        // SAFETY: Caller guarantees non-null `expected_pubkey_hex` is NUL-terminated.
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
