#pragma once

#ifdef QORTIME_USE_EXTERNAL_ABI
#include <qor_core.h>
#else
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

const char* qor_core_version(void);
qor_status_t qor_verify_receipt_v0_json(const uint8_t* json_ptr, size_t json_len,
    const char* expected_pubkey_hex, char** out_json, size_t* out_len);
qor_status_t qor_verify_sidecar_v1_json(const uint8_t* json_ptr, size_t json_len,
    const char* expected_pubkey_hex, char** out_json, size_t* out_len);
void qor_core_free_string(char* ptr);

#ifdef __cplusplus
}
#endif
#endif
