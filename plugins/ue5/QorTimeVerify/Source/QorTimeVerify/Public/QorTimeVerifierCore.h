#pragma once

#include "QorCoreAbi.h"
#include <string>

namespace QorTimeVerifierCore {
struct VerifyResult {
    bool ok;
    qor_status_t status;
    std::string payload_json;
    std::string error_code;
};

std::string CoreVersion();
VerifyResult VerifyReceiptV0(const std::string& json, const std::string& expected_pubkey_hex = "");
VerifyResult VerifySidecarV1(const std::string& json, const std::string& expected_pubkey_hex = "");
}
