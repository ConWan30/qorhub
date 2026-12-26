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

/*
 * QorHub v2 kernel projections — outputs are byte-identical canonical JSON
 * to the wasm `qor-verify-wasm` entrypoints of the same base name.
 * All follow the standard contract: (ptr,len) UTF-8 inputs (max 16 MiB),
 * heap-allocated NUL-terminated JSON into out_json/out_len (free via
 * qor_core_free_string); NULL/empty input -> QOR_ERR_NULL_ARG.
 */

/* Strict Qor-JCS-v2 canonicalization -> {"canonical","ok"}. */
qor_status_t qor_canonicalize_jcs_v2(
    const uint8_t* input_ptr,
    size_t input_len,
    char** out_json,
    size_t* out_len
);

/*
 * AlgorithmId registry signature verification (hex-encoded fields).
 * alg_id: registry u16 (0x0001 ed25519-strict .. 0x0303 slh-dsa-sha2-256s).
 * ctx may be an empty string for the wire-empty context policy.
 */
qor_status_t qor_verify_signature_v2(
    uint16_t alg_id,
    const uint8_t* pk_ptr,
    size_t pk_len,
    const uint8_t* msg_ptr,
    size_t msg_len,
    const uint8_t* ctx_ptr,
    size_t ctx_len,
    const uint8_t* sig_ptr,
    size_t sig_len,
    char** out_json,
    size_t* out_len
);

/* Graded qor.verdict.v2 derivation -> {"ok","verdict"}. */
qor_status_t qor_derive_verdict_v2(
    const uint8_t* record_ptr,
    size_t record_len,
    char** out_json,
    size_t* out_len
);

/* RFC 6962 domain-separated Merkle root over a JSON array of hex digests. */
qor_status_t qor_merkle_root_v2(
    const uint8_t* leaves_ptr,
    size_t leaves_len,
    char** out_json,
    size_t* out_len
);

/* Evaluate one named conformance.v2 vector -> outcome row object. */
qor_status_t qor_evaluate_vector_v2(
    const uint8_t* name_ptr,
    size_t name_len,
    const uint8_t* corpus_ptr,
    size_t corpus_len,
    char** out_json,
    size_t* out_len
);

/* Evaluate every conformance.v2 vector -> {"digest","failed","ok","passed","skipped","total"}. */
qor_status_t qor_run_conformance_vectors_v2(
    const uint8_t* corpus_ptr,
    size_t corpus_len,
    char** out_json,
    size_t* out_len
);

/* Run a qorhub.vectors.v0 document -> {"digest","failed","ok","passed","total"}. */
qor_status_t qor_run_conformance_vectors(
    const uint8_t* corpus_ptr,
    size_t corpus_len,
    char** out_json,
    size_t* out_len
);

/*
 * RFC 9901 SD-JWT selective-disclosure check (Standard §6.2 Tier 1).
 * kb_json_ptr may be NULL iff kb_json_len == 0 (no key binding).
 */
qor_status_t qor_verify_sd_jwt_v2(
    const uint8_t* presentation_ptr,
    size_t presentation_len,
    uint16_t issuer_alg_id,
    const uint8_t* issuer_pk_hex_ptr,
    size_t issuer_pk_hex_len,
    const uint8_t* kb_json_ptr,
    size_t kb_json_len,
    char** out_json,
    size_t* out_len
);

qor_status_t qor_run_adversarial_vectors_v1(
    const uint8_t *corpus_ptr,
    size_t corpus_len,
    char **out_json,
    size_t *out_len
);

#ifdef __cplusplus
}
#endif

#endif /* QOR_CORE_H */
