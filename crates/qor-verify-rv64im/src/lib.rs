//! `qor-verify-rv64im`: `riscv64im`-bound `#![no_std]` FFI projection of
//! `qor-verify-core` built with `default-features = false` (zero allocator).
//!
//! Every entrypoint forwards into `qor_verify_core` — zero verification or
//! cryptographic logic is duplicated. The C ABI uses caller-owned buffers
//! only: inputs are `(ptr, len)` borrowed slices, opaque state blobs are
//! caller-allocated with `*_size()` / `*_align()` layout queries, and
//! errors return `-(VerifyError discriminant) - 2` (`-1` = null pointer).
//!
//! Sized by `scripts/check_rv64im_size.py`: stripped `.text` + `.rodata`
//! of the linked kernel must stay <= 40,960 bytes on RV64IM.
//!
//! Signature verification is intentionally absent: `pq::verify` is a
//! monolithic registry dispatch and `qor-verify-core` enables all three
//! `fips204` ML-DSA sizes unconditionally, so any link of the signature
//! path drags ml-dsa-44/65/87 + ed25519 + curve25519 into the image
//! (measured 85,304 B with this full export set, vs 29,714 B kernel-only).
//! Splitting the per-suite arms behind core Cargo features is the
//! unblock path for a <=40 KiB composite-capable build.

#![no_std]

#[cfg(feature = "sig")]
pub mod sig;

use core::{ptr, slice};

use qor_verify_core::*;

/// C ABI `(ptr, len)` pair for a borrowed slice (e.g. a KEL event list).
#[repr(C)]
pub struct QorBytes {
    pub ptr: *const u8,
    pub len: usize,
}

const NULLPTR: i32 = -1;
fn ec(e: VerifyError) -> i32 { -(e as i32) - 2 }

#[inline]
unsafe fn slice_in<'a>(p: *const u8, n: usize) -> Result<&'a [u8], i32> {
    if p.is_null() && n != 0 { return Err(NULLPTR) }
    Ok(slice::from_raw_parts(p, n))
}

#[inline]
unsafe fn slice_out<'a>(p: *mut u8, n: usize) -> Result<&'a mut [u8], i32> {
    if p.is_null() && n != 0 { return Err(NULLPTR) }
    Ok(slice::from_raw_parts_mut(p, n))
}

#[inline]
unsafe fn out32(p: *mut u8, v: [u8; 32]) -> i32 {
    if p.is_null() { return NULLPTR }
    ptr::copy_nonoverlapping(v.as_ptr(), p, 32);
    0
}

#[inline]
fn alg(id: u16) -> Result<AlgorithmId, i32> {
    AlgorithmId::from_u16(id).ok_or(NULLPTR).map_err(|_| ec(VerifyError::BadKeyId))
}

// ---- Qor-JCS-v2 --------------------------------------------------------

/// Strict Qor-JCS-v2 validation of `src[..len]`. `0` = valid.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_jcs_v2_validate(src: *const u8, len: usize) -> i32 {
    match slice_in(src, len) {
        Ok(b) => match validate_v2(b) { Ok(()) => 0, Err(e) => ec(e) },
        Err(e) => e,
    }
}

/// Canonicalize `src` into `out[..cap]`. Returns written length or
/// a negative error code.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_jcs_v2_canonicalize(
    src: *const u8, len: usize, out: *mut u8, cap: usize,
) -> isize {
    let (b, o) = match (slice_in(src, len), slice_out(out, cap)) {
        (Ok(b), Ok(o)) => (b, o),
        _ => return NULLPTR as isize,
    };
    match canonicalize_v2_into(b, o) {
        Ok(n) => n as isize,
        Err(e) => ec(e) as isize,
    }
}

// ---- qor.dsse.v2 -------------------------------------------------------

/// Streaming `SHA-256(DSSEv1 PAE)` over `(payload_type, payload)` into
/// `out[32]`.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_pae_sha256(
    pt: *const u8, pt_len: usize, pl: *const u8, pl_len: usize, out: *mut u8,
) -> i32 {
    let (t, p) = match (slice_in(pt, pt_len), slice_in(pl, pl_len)) {
        (Ok(t), Ok(p)) => (t, p),
        _ => return NULLPTR,
    };
    out32(out, pae_sha256(t, p))
}

/// Decode strict unpadded base64url into `out[..cap]`; returns length.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_b64url_decode(
    src: *const u8, len: usize, out: *mut u8, cap: usize,
) -> isize {
    let (b, o) = match (slice_in(src, len), slice_out(out, cap)) {
        (Ok(b), Ok(o)) => (b, o),
        _ => return NULLPTR as isize,
    };
    match b64url_decode(b, o) { Ok(n) => n as isize, Err(e) => ec(e) as isize }
}

/// Write `DSSEv1 PAE` bytes for `(payload_type, payload)` into
/// `out[..cap]`; returns the written length.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_pae_write(
    pt: *const u8, pt_len: usize, pl: *const u8, pl_len: usize,
    out: *mut u8, cap: usize,
) -> isize {
    let (t, p, o) = match (
        slice_in(pt, pt_len),
        slice_in(pl, pl_len),
        slice_out(out, cap),
    ) {
        (Ok(t), Ok(p), Ok(o)) => (t, p, o),
        _ => return NULLPTR as isize,
    };
    match pae_write(t, p, o) { Ok(n) => n as isize, Err(e) => ec(e) as isize }
}

/// Required `out` capacity for `qor_rv64im_pae_write`.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_pae_len(
    pt: *const u8, pt_len: usize, pl: *const u8, pl_len: usize,
) -> isize {
    let (t, p) = match (slice_in(pt, pt_len), slice_in(pl, pl_len)) {
        (Ok(t), Ok(p)) => (t, p),
        _ => return NULLPTR as isize,
    };
    pae_len(t, p) as isize
}

/// `SHA-256(data)` into `out[32]`.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_sha256(p: *const u8, n: usize, out: *mut u8) -> i32 {
    match slice_in(p, n) { Ok(b) => out32(out, sha256_32(b)), Err(e) => e }
}

/// Write `v` as canonical base-10 ASCII into `out[..cap]`; returns length.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_u64_ascii(v: u64, out: *mut u8, cap: usize) -> isize {
    match slice_out(out, cap) {
        Ok(o) => match u64_to_ascii(v, o) {
            Ok(n) => n as isize,
            Err(e) => ec(e) as isize,
        },
        Err(e) => e as isize,
    }
}

// ---- RFC 6962 Merkle sealing --------------------------------------------

/// `0x00 || pae_sha256` leaf digest.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_merkle_leaf(pae: *const u8, out: *mut u8) -> i32 {
    match slice_in(pae, 32) {
        Ok(b) => out32(out, merkle_leaf(b.try_into().unwrap_or(&[0u8; 32]))),
        Err(e) => e,
    }
}

/// `0x01 || left || right` inner-node digest.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_merkle_node(
    left: *const u8, right: *const u8, out: *mut u8,
) -> i32 {
    match (slice_in(left, 32), slice_in(right, 32)) {
        (Ok(l), Ok(r)) => out32(
            out,
            merkle_node(l.try_into().unwrap_or(&[0u8; 32]), r.try_into().unwrap_or(&[0u8; 32])),
        ),
        _ => NULLPTR,
    }
}

/// Tree root over `count` packed 32-byte leaf digests at `leaves`.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_merkle_root(
    leaves: *const u8, count: usize, out: *mut u8,
) -> i32 {
    if leaves.is_null() && count != 0 { return NULLPTR }
    if count == 0 { return out32(out, empty_root()) }
    let raw = slice::from_raw_parts(leaves, count * 32);
    let mut buf = [[0u8; 32]; 64];
    if count > buf.len() { return ec(VerifyError::TruncatedLog) }
    for (i, d) in buf.iter_mut().enumerate().take(count) {
        d.copy_from_slice(&raw[i * 32..i * 32 + 32]);
    }
    match merkle_root(&buf[..count]) { Ok(r) => out32(out, r), Err(e) => ec(e) }
}

/// `true` when a seal is due (`SEAL_INTERVAL` boundary or `closing`).
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_seal_due(hop_count: u64, closing: i32) -> i32 {
    seal_due(hop_count, closing != 0) as i32
}

/// `size_of::<MerkleStack>()` for caller-side opaque allocation.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_merkle_stack_size() -> usize {
    core::mem::size_of::<MerkleStack>()
}

/// `align_of::<MerkleStack>()`.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_merkle_stack_align() -> usize {
    core::mem::align_of::<MerkleStack>()
}

/// Initialize a `MerkleStack` inside a caller-owned blob.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_merkle_stack_init(state: *mut u8) -> i32 {
    if state.is_null() { return NULLPTR }
    ptr::write(state.cast::<MerkleStack>(), MerkleStack::new());
    0
}

/// Push one `pae_sha256` leaf; returns `0` (`-2-d` on stack overflow).
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_merkle_stack_push(
    state: *mut u8, pae: *const u8,
) -> i32 {
    let b = match slice_in(pae, 32) { Ok(b) => b, Err(e) => return e };
    if state.is_null() { return NULLPTR }
    match (*state.cast::<MerkleStack>()).push_leaf(b.try_into().unwrap_or(&[0u8; 32])) {
        Ok(()) => 0,
        Err(e) => ec(e),
    }
}

/// Current tree root from an opaque `MerkleStack` blob.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_merkle_stack_root(state: *const u8, out: *mut u8) -> i32 {
    if state.is_null() { return NULLPTR }
    out32(out, (*state.cast::<MerkleStack>()).root())
}

// ---- qorhub.kel.v2 -----------------------------------------------------

/// Validate one `qorhub.kel.v2` event; `canon` is caller scratch
/// (`>= MAX_KEL_EVENT`).
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_kel_event_validate(
    json: *const u8, len: usize, canon: *mut u8, canon_cap: usize,
) -> i32 {
    let (j, c) = match (slice_in(json, len), slice_out(canon, canon_cap)) {
        (Ok(j), Ok(c)) => (j, c),
        _ => return NULLPTR,
    };
    match validate_kel_event(j, c) { Ok(_) => 0, Err(e) => ec(e) }
}

/// `SHA-256` digest over the canonical form of one KEL event.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_kel_event_digest(
    json: *const u8, len: usize, canon: *mut u8, canon_cap: usize, out: *mut u8,
) -> i32 {
    let (j, c) = match (slice_in(json, len), slice_out(canon, canon_cap)) {
        (Ok(j), Ok(c)) => (j, c),
        _ => return NULLPTR,
    };
    match kel_event_digest(j, c) { Ok(d) => out32(out, d), Err(e) => ec(e) }
}

#[inline]
unsafe fn kel_event_list<'a>(evs: *const QorBytes, count: usize) -> Result<[&'a [u8]; 64], i32> {
    let mut list: [&[u8]; 64] = [b""; 64];
    if evs.is_null() && count != 0 { return Err(NULLPTR) }
    if count > list.len() { return Err(ec(VerifyError::TruncatedLog)) }
    for (i, slot) in list.iter_mut().enumerate().take(count) {
        let e = &*evs.add(i);
        *slot = slice_in(e.ptr, e.len)?;
    }
    Ok(list)
}

/// Verify a KEL chain (inception rules + digest chaining) over
/// `count` events.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_kel_chain(evs: *const QorBytes, count: usize) -> i32 {
    match kel_event_list(evs, count) {
        Ok(list) => match verify_kel_chain(&list[..count]) { Ok(()) => 0, Err(e) => ec(e) },
        Err(e) => e,
    }
}

/// Detect digest divergence between sibling KEL events (`1` = duplicity,
/// `0` = coherent).
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_kel_duplicity(evs: *const QorBytes, count: usize) -> i32 {
    match kel_event_list(evs, count) {
        Ok(list) => match detect_kel_duplicity(&list[..count]) {
            Ok(dup) => dup as i32,
            Err(e) => ec(e),
        },
        Err(e) => e,
    }
}

// ---- qor.verdict.v2 ----------------------------------------------------

/// Derive the graded verdict for a `qor.verdict.v2` record; writes the
/// registry name bytes into `out[..cap]` and returns its length.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_verdict_derive(
    json: *const u8, len: usize, canon: *mut u8, canon_cap: usize,
    out: *mut u8, cap: usize,
) -> isize {
    let (j, c, o) = match (
        slice_in(json, len),
        slice_out(canon, canon_cap),
        slice_out(out, cap),
    ) {
        (Ok(j), Ok(c), Ok(o)) => (j, c, o),
        _ => return NULLPTR as isize,
    };
    let name = derive_verdict(j, c).name().as_bytes();
    if name.len() > o.len() { return ec(VerifyError::BufferTooSmall) as isize }
    o[..name.len()].copy_from_slice(name);
    name.len() as isize
}

/// Chain grading: `chain_ok`/`anchored`/`hw_witnessed` -> verdict index
/// in `VerdictCode::ALL` (`-1` impossible).
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_grade_chain(
    chain_ok: i32, anchored: i32, hw_witnessed: i32,
) -> i32 {
    let v = grade_chain(chain_ok != 0, anchored != 0, hw_witnessed != 0);
    VerdictCode::ALL.iter().position(|&c| c == v).unwrap_or(0) as i32
}

// ---- AlgorithmId registry ----------------------------------------------

/// `qorkey:sha256` thumbprint `SHA-256(u16_be(alg) || pk)` into `out[32]`.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_key_thumbprint(
    alg_id: u16, pk: *const u8, pk_len: usize, out: *mut u8,
) -> i32 {
    let a = match alg(alg_id) { Ok(a) => a, Err(e) => return e };
    match slice_in(pk, pk_len) {
        Ok(k) => match key_thumbprint(a, k) { Ok(t) => out32(out, t), Err(e) => ec(e) },
        Err(e) => e,
    }
}

/// `qorkey:sha256:<64hex>` ASCII keyid into `out[..cap]` (78 bytes).
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_keyid(
    alg_id: u16, pk: *const u8, pk_len: usize, out: *mut u8, cap: usize,
) -> isize {
    let a = match alg(alg_id) { Ok(a) => a, Err(e) => return e as isize };
    let (k, o) = match (slice_in(pk, pk_len), slice_out(out, cap)) {
        (Ok(k), Ok(o)) => (k, o),
        _ => return NULLPTR as isize,
    };
    match keyid_ascii(a, k, o) { Ok(n) => n as isize, Err(e) => ec(e) as isize }
}

// ---- qor.session.v2 streaming verifier ---------------------------------
// Only the crypto-free tracking surface is exposed (hop digests, Merkle
// state, seal scheduling): `verify_seal_record` reaches `pq::verify`
// transitively and is omitted for the <=40 KiB budget (see header note).

/// `size_of::<SessionVerifierV2>()` for caller-side opaque allocation.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_session_size() -> usize {
    core::mem::size_of::<SessionVerifierV2>()
}

/// `align_of::<SessionVerifierV2>()`.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_session_align() -> usize {
    core::mem::align_of::<SessionVerifierV2>()
}

/// Initialize a `SessionVerifierV2` inside a caller-owned blob.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_session_init(state: *mut u8) -> i32 {
    if state.is_null() { return NULLPTR }
    ptr::write(state.cast::<SessionVerifierV2>(), SessionVerifierV2::new());
    0
}

/// Record one hop `pae_sha256`; returns `1` when a seal is now due.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_session_add_hop(state: *mut u8, pae: *const u8) -> i32 {
    let b = match slice_in(pae, 32) { Ok(b) => b, Err(e) => return e };
    if state.is_null() { return NULLPTR }
    match (*state.cast::<SessionVerifierV2>())
        .add_hop_digest(b.try_into().unwrap_or(&[0u8; 32]))
    {
        Ok(due) => due as i32,
        Err(e) => ec(e),
    }
}

/// Current hop count of a `SessionVerifierV2` blob.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_session_hop_count(state: *const u8) -> u64 {
    if state.is_null() { return 0 }
    (*state.cast::<SessionVerifierV2>()).hop_count()
}

/// Current seal count.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_session_seal_count(state: *const u8) -> u64 {
    if state.is_null() { return 0 }
    (*state.cast::<SessionVerifierV2>()).seal_count()
}

/// Whether a periodic seal is due at the session's current hop count.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_session_seal_due(state: *const u8, closing: i32) -> i32 {
    if state.is_null() { return NULLPTR }
    (*state.cast::<SessionVerifierV2>()).seal_due(closing != 0) as i32
}

/// Current Merkle root of the session's hop tree.
///
/// # Safety
/// Input pointers must be valid for their accompanying length
/// or count bytes (or the documented fixed size); `out` and
/// `state` must be writable for the documented size. `state`
/// blobs must come from the matching `*_init` over memory sized
/// and aligned by `*_size()`/`*_align()`.
#[no_mangle]
pub unsafe extern "C" fn qor_rv64im_session_root(state: *const u8, out: *mut u8) -> i32 {
    if state.is_null() { return NULLPTR }
    out32(out, (*state.cast::<SessionVerifierV2>()).merkle_root())
}
