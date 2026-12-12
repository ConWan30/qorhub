#include "QorTimeVerifierCore.h"

namespace QorTimeVerifierCore {
namespace {
struct QorCoreStringGuard {
    char* ptr = nullptr;
    QorCoreStringGuard() = default;
    QorCoreStringGuard(const QorCoreStringGuard&) = delete;
    QorCoreStringGuard& operator=(const QorCoreStringGuard&) = delete;
    ~QorCoreStringGuard() { qor_core_free_string(ptr); }
};

const char* ErrorCode(qor_status_t status)
{
    switch (status) {
    case QOR_OK: return "";
    case QOR_ERR_NULL_ARG: return "QOR_ERR_NULL_ARG";
    case QOR_ERR_INVALID_UTF8: return "QOR_ERR_INVALID_UTF8";
    case QOR_ERR_INVALID_JSON: return "QOR_ERR_INVALID_JSON";
    case QOR_ERR_VERIFY_FAILED: return "QOR_ERR_VERIFY_FAILED";
    case QOR_ERR_INPUT_TOO_LARGE: return "QOR_ERR_INPUT_TOO_LARGE";
    case QOR_ERR_PANIC: return "QOR_ERR_PANIC";
    default: return "QOR_ERR_UNKNOWN";
    }
}

VerifyResult Verify(decltype(&qor_verify_receipt_v0_json) call,
                    const std::string& json, const std::string& key)
{
    if (json.empty() || json.size() > 16u * 1024u * 1024u)
        return {false, QOR_ERR_INPUT_TOO_LARGE, {}, ErrorCode(QOR_ERR_INPUT_TOO_LARGE)};
    // A C string cannot represent the suffix after an embedded NUL.
    if (key.find('\0') != std::string::npos)
        return {false, QOR_ERR_VERIFY_FAILED, {}, "INVALID_PIN"};

    QorCoreStringGuard output;
    size_t length = 0;
    auto status = call(reinterpret_cast<const uint8_t*>(json.data()), json.size(),
                       key.empty() ? nullptr : key.c_str(), &output.ptr, &length);
    if (status == QOR_OK && (!output.ptr || length == 0))
        return {false, QOR_ERR_VERIFY_FAILED, {}, "MISSING_OUTPUT"};
    return {status == QOR_OK, status, output.ptr ? std::string(output.ptr, length) : std::string(),
            ErrorCode(status)};
}
}

std::string CoreVersion()
{
    const char* version = qor_core_version();
    return version ? version : "";
}

VerifyResult VerifyReceiptV0(const std::string& json, const std::string& key)
{
    return Verify(qor_verify_receipt_v0_json, json, key);
}

VerifyResult VerifySidecarV1(const std::string& json, const std::string& key)
{
    return Verify(qor_verify_sidecar_v1_json, json, key);
}
}
