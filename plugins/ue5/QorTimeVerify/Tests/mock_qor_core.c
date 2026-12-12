#include "QorCoreAbi.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

static int live, calls, expected_sidecar;
static const char *expected_key, *expected_bytes, *response;
static size_t expected_size;
static qor_status_t result;

void mock_expect(int sidecar, const char* bytes, size_t size, const char* key,
                 qor_status_t status, const char* payload)
{
    calls = 0;
    expected_sidecar = sidecar;
    expected_bytes = bytes;
    expected_size = size;
    expected_key = key;
    result = status;
    response = payload;
}

int mock_live_allocations(void) { return live; }
int mock_calls(void) { return calls; }
const char* qor_core_version(void) { return "mock-0.1.0"; }

void qor_core_free_string(char* ptr)
{
    if (ptr) {
        assert(live > 0);
        --live;
        free(ptr);
    }
}

static qor_status_t reply(int sidecar, const uint8_t* bytes, size_t size,
                          const char* key, char** out, size_t* len)
{
    ++calls;
    assert(sidecar == expected_sidecar);
    assert(size == expected_size && memcmp(bytes, expected_bytes, size) == 0);
    assert(expected_key ? key && strcmp(key, expected_key) == 0 : key == NULL);
    *out = NULL;
    *len = 0;
    if (response) {
        *len = strlen(response);
        *out = malloc(*len + 1);
        assert(*out);
        memcpy(*out, response, *len + 1);
        ++live;
    }
    return result;
}

qor_status_t qor_verify_receipt_v0_json(const uint8_t* bytes, size_t size,
                                       const char* key, char** out, size_t* len)
{
    return reply(0, bytes, size, key, out, len);
}

qor_status_t qor_verify_sidecar_v1_json(const uint8_t* bytes, size_t size,
                                       const char* key, char** out, size_t* len)
{
    return reply(1, bytes, size, key, out, len);
}
