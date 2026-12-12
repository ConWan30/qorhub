#include "QorTimeVerifierCore.h"
#include <cassert>
#include <iostream>

extern "C" {
void mock_expect(int, const char*, size_t, const char*, qor_status_t, const char*);
int mock_calls(void);
int mock_live_allocations(void);
}

int main()
{
    using namespace QorTimeVerifierCore;
    assert(CoreVersion() == "mock-0.1.0");
    assert(mock_live_allocations() == 0);
    int passed = 1;
    const size_t cap = 16u * 1024u * 1024u;
    const std::string pin(64, 'a');
    for (bool sidecar : {false, true}) {
        auto verify = sidecar ? VerifySidecarV1 : VerifyReceiptV0;
        auto check = [&](const std::string& input, const std::string& key,
                         qor_status_t returned, const char* payload,
                         qor_status_t expected, const char* error, int calls = 1) {
            mock_expect(sidecar, input.data(), input.size(), key.empty() ? nullptr : key.c_str(),
                        returned, payload);
            auto result = verify(input, key);
            assert(mock_calls() == calls);
            assert(result.ok == (expected == QOR_OK));
            assert(result.status == expected);
            assert(result.error_code == error);
            assert(result.payload_json == (calls && payload ? payload : ""));
            assert(mock_live_allocations() == 0);
            ++passed;
        };
        check("{}", "", QOR_OK, "{\"ok\":true}", QOR_OK, "");
        check(u8"{\"id\":\"é\"}", pin, QOR_OK, "{}", QOR_OK, "");
        check("{}", pin, QOR_ERR_VERIFY_FAILED, "{\"ok\":false}",
              QOR_ERR_VERIFY_FAILED, "QOR_ERR_VERIFY_FAILED");
        check(std::string("{\0}", 3), "", QOR_ERR_INVALID_JSON, "{}",
              QOR_ERR_INVALID_JSON, "QOR_ERR_INVALID_JSON");
        check("\xff", "", QOR_ERR_INVALID_UTF8, nullptr, QOR_ERR_INVALID_UTF8, "QOR_ERR_INVALID_UTF8");
        check("{}", "", QOR_ERR_PANIC, "{}", QOR_ERR_PANIC, "QOR_ERR_PANIC");
        check("{}", "", QOR_OK, nullptr, QOR_ERR_VERIFY_FAILED, "MISSING_OUTPUT");
        check("{}", "", QOR_OK, "", QOR_ERR_VERIFY_FAILED, "MISSING_OUTPUT");
        check("", "", QOR_OK, "{}", QOR_ERR_INPUT_TOO_LARGE, "QOR_ERR_INPUT_TOO_LARGE", 0);
        check(std::string(cap, ' '), "", QOR_OK, "{}", QOR_OK, "");
        check(std::string(cap + 1, ' '), "", QOR_OK, "{}", QOR_ERR_INPUT_TOO_LARGE,
              "QOR_ERR_INPUT_TOO_LARGE", 0);
        check("{}", pin + '\0', QOR_OK, "{}", QOR_ERR_VERIFY_FAILED, "INVALID_PIN", 0);
    }
    std::cout << passed << " cases passed\n";
}
