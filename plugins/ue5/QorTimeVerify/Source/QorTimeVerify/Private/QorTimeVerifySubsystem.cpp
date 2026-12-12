#include "QorTimeVerifySubsystem.h"
#include "QorTimeVerifierCore.h"
#include "Containers/StringConv.h"

namespace {
std::string QorUtf8(const FString& Text)
{
    FTCHARToUTF8 Bytes(*Text, Text.Len());
    return std::string(reinterpret_cast<const char*>(Bytes.Get()), Bytes.Length());
}

bool CopyQorResult(const QorTimeVerifierCore::VerifyResult& Result,
                   FString& PayloadJson, FString& ErrorCode)
{
    PayloadJson = UTF8_TO_TCHAR(Result.payload_json.c_str());
    ErrorCode = UTF8_TO_TCHAR(Result.error_code.c_str());
    return Result.ok;
}
}

bool UQorTimeVerifySubsystem::VerifyReceiptV0Json(const FString& Json, const FString& ExpectedPubkeyHex,
                                                 FString& PayloadJson, FString& ErrorCode)
{
    return CopyQorResult(QorTimeVerifierCore::VerifyReceiptV0(QorUtf8(Json), QorUtf8(ExpectedPubkeyHex)),
                         PayloadJson, ErrorCode);
}

bool UQorTimeVerifySubsystem::VerifySidecarV1Json(const FString& Json, const FString& ExpectedPubkeyHex,
                                                 FString& PayloadJson, FString& ErrorCode)
{
    return CopyQorResult(QorTimeVerifierCore::VerifySidecarV1(QorUtf8(Json), QorUtf8(ExpectedPubkeyHex)),
                         PayloadJson, ErrorCode);
}
