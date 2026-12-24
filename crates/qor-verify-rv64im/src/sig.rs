//! Optional `no_alloc` signature verification C ABI for RV64IM (`feature = "sig"`).
//!
//! Kept in a separate module gated on `feature = "sig"` so the default
//! BunkerNet kernel image stays <= 40,960 bytes (`scripts/check_rv64im_size.py`).

use core::slice;

use qor_verify_core::{verify, AlgorithmId, VerifyError};

const NULLPTR: i32 = -1;
fn ec(e: VerifyError) -> i32 {
    -(e as i32) - 2
}

/// Verify a signature over `msg` with `ctx` under `alg_id` (`no_alloc`).
/// Returns `0` on valid signature, negative error code otherwise.
///
/// # Safety
/// Every non-zero-length slice pointer must be valid for its accompanying length.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_verify_sig(
    alg_id: u16,
    pk: *const u8,
    pk_len: usize,
    msg: *const u8,
    msg_len: usize,
    ctx: *const u8,
    ctx_len: usize,
    sig: *const u8,
    sig_len: usize,
) -> i32 {
    if (pk.is_null() && pk_len != 0)
        || (msg.is_null() && msg_len != 0)
        || (ctx.is_null() && ctx_len != 0)
        || (sig.is_null() && sig_len != 0)
    {
        return NULLPTR;
    }
    let Some(alg) = AlgorithmId::from_u16(alg_id) else {
        return ec(VerifyError::BadKeyId);
    };
    let pk_s = if pk_len == 0 { &[] } else { slice::from_raw_parts(pk, pk_len) };
    let msg_s = if msg_len == 0 { &[] } else { slice::from_raw_parts(msg, msg_len) };
    let ctx_s = if ctx_len == 0 { &[] } else { slice::from_raw_parts(ctx, ctx_len) };
    let sig_s = if sig_len == 0 { &[] } else { slice::from_raw_parts(sig, sig_len) };
    match verify(alg, pk_s, msg_s, ctx_s, sig_s) {
        Ok(()) => 0,
        Err(e) => ec(e),
    }
}
