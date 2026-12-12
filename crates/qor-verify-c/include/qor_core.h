#ifndef QOR_CORE_H
#define QOR_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum qor_status_t {
    QOR_OK = 0,
    QOR_ERR_NULL_ARG = 1,
    QOR_ERR_INVALID_UTF8 = 2,
    QOR_ERR_INVALID_JSON = 3,
    QOR_ERR_VERIFY_FAILED = 4,
    QOR_ERR_INPUT_TOO_LARGE = 5,
    QOR_ERR_PANIC = 6
} qor_status_t;

/* Returns a static NUL-terminated version string. Caller must NOT free it. */
const char* qor_core_version(void);

/*
 * Verify a strict JCS qor-receipt/v0 JSON document via qor-verify-core::verify_receipt_v0.
 * - json_ptr/json_len: UTF-8 JSON bytes (max 16 MiB, non-empty).
 * - expected_pubkey_hex: required caller-pinned 64-char lowercase hex Ed25519 referee pubkey (NULL/"" fails closed).
 * - Scope: verifies envelope signatures only (out_json includes "scope":"envelope_signatures_only",
 *   NOT a full match trust-tier or replay claim).
 * - out_json/out_len: receives heap-allocated NUL-terminated JSON string and byte length excluding NUL.
 *   Caller must release non-NULL *out_json via qor_core_free_string().
 */
qor_status_t qor_verify_receipt_v0_json(
    const uint8_t* json_ptr,
    size_t json_len,
    const char* expected_pubkey_hex,
    char** out_json,
    size_t* out_len
);

/*
 * Verify a qortrio.sidecar.v1 JSON document via qor-verify-core.
 * - json_ptr/json_len: UTF-8 JSON bytes (max 16 MiB, non-empty).
 * - expected_pubkey_hex: required caller-pinned 64-char lowercase hex Ed25519 pubkey (NULL/"" fails closed).
 * - Caller responsibility: compare summary.parent_receipt_jcs_sha256 from out_json against
 *   the verified receipt's receipt_jcs_sha256 before binding the sidecar to a match.
 * - out_json/out_len: receives heap-allocated NUL-terminated JSON string and byte length excluding NUL.
 *   Caller must release non-NULL *out_json via qor_core_free_string().
 */
qor_status_t qor_verify_sidecar_v1_json(
    const uint8_t* json_ptr,
    size_t json_len,
    const char* expected_pubkey_hex,
    char** out_json,
    size_t* out_len
);

/* NULL-safe deallocator for strings returned in *out_json. */
void qor_core_free_string(char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* QOR_CORE_H */
