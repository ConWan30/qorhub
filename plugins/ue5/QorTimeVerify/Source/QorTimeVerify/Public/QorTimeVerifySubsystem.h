#pragma once

#include "CoreMinimal.h"
#include "Subsystems/GameInstanceSubsystem.h"
#include "QorTimeVerifySubsystem.generated.h"

UCLASS()
class QORTIMEVERIFY_API UQorTimeVerifySubsystem : public UGameInstanceSubsystem
{
    GENERATED_BODY()

public:
    /** Returns verifier call success. Read PayloadJson for the receipt result. */
    UFUNCTION(BlueprintCallable, Category="QorTime|Verify")
    bool VerifyReceiptV0Json(const FString& Json, const FString& ExpectedPubkeyHex,
                             FString& PayloadJson, FString& ErrorCode);

    /** Call success does not imply a PASS correlation verdict. */
    UFUNCTION(BlueprintCallable, Category="QorTime|Verify")
    bool VerifySidecarV1Json(const FString& Json, const FString& ExpectedPubkeyHex,
                             FString& PayloadJson, FString& ErrorCode);
};
