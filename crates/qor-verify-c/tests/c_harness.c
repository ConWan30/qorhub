#include "qor_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fail_msg(const char* msg) {
    fprintf(stderr, "c_harness FAIL: %s\n", msg);
    exit(1);
}

int main(void) {
    const char* ver = qor_core_version();
    if (ver == NULL || ver[0] == '\0') {
        fail_msg("qor_core_version returned null or empty");
    }

    /* NULL-safe free no-op */
    qor_core_free_string(NULL);

    /* Null argument fail-closed checks */
    char* out_json = (char*)0x1;
    size_t out_len = 99;
    qor_status_t st = qor_verify_sidecar_v1_json(NULL, 10, NULL, &out_json, &out_len);
    if (st != QOR_ERR_NULL_ARG || out_json != NULL || out_len != 0) {
        fail_msg("expected QOR_ERR_NULL_ARG with cleared outputs on NULL json_ptr");
    }

    /* > 16 MiB input cap */
    const uint8_t tiny[2] = { '{', '}' };
    st = qor_verify_receipt_v0_json(tiny, (size_t)(16U * 1024U * 1024U + 1U), NULL, &out_json, &out_len);
    if (st != QOR_ERR_INPUT_TOO_LARGE || out_json != NULL || out_len != 0) {
        fail_msg("expected QOR_ERR_INPUT_TOO_LARGE");
    }

    /* Invalid JSON rejection */
    const char* bad_json = "{\"schema\":\"qortrio.sidecar.v1\",\"x\":1.25}";
    st = qor_verify_sidecar_v1_json(
        (const uint8_t*)bad_json,
        strlen(bad_json),
        NULL,
        &out_json,
        &out_len
    );
    if (st != QOR_ERR_INVALID_JSON || out_json == NULL || out_len == 0) {
        fail_msg("expected QOR_ERR_INVALID_JSON on float JSON");
    }
    if (strstr(out_json, "FLOAT_FORBIDDEN") == NULL) {
        qor_core_free_string(out_json);
        fail_msg("expected FLOAT_FORBIDDEN in out_json");
    }
    qor_core_free_string(out_json);

    /* Unpinned receipt must fail closed with QOR_ERR_VERIFY_FAILED (PINNED_PUBKEY_REQUIRED) */
    const char* min_json = "{\"schema\":\"qor-receipt/v0\"}";
    st = qor_verify_receipt_v0_json(
        (const uint8_t*)min_json,
        strlen(min_json),
        NULL,
        &out_json,
        &out_len
    );
    if (st != QOR_ERR_VERIFY_FAILED || out_json == NULL || strstr(out_json, "PINNED_PUBKEY_REQUIRED") == NULL) {
        qor_core_free_string(out_json);
        fail_msg("expected PINNED_PUBKEY_REQUIRED on NULL pubkey");
    }
    qor_core_free_string(out_json);

    printf("c_harness PASS (%s)\n", ver);
    return 0;
}
