# QorTime Verify (Apache-2.0)

Build the panic-safe `libqor_core` static library from the repository root using the
`release-ffi` profile (`panic = "unwind"` so `catch_unwind` stays active across the C ABI):

```sh
cargo build -p qor_core --profile release-ffi --locked
```

Copy `QorTimeVerify` into your Unreal project's `Plugins` directory and stage the built
artifacts relative to this plugin:

- `ThirdParty/QorCore/Include/qor_core.h` (from `crates/qor-verify-c/include/qor_core.h`)
- `ThirdParty/QorCore/Lib/Win64/qor_core.lib` (from `target/release-ffi/qor_core.lib`)
- `ThirdParty/QorCore/Lib/Linux/libqor_core.a` (from `target/release-ffi/libqor_core.a`)

Enable QorTime Verify and rebuild the project. Get the QorTime Verify game instance
subsystem in Blueprint and call `VerifyReceiptV0Json` or `VerifySidecarV1Json`.

## Security & Caller Responsibilities

- **Caller-pinned keys required:** Both `VerifyReceiptV0Json` and `VerifySidecarV1Json`
  require a caller-pinned 64-char lowercase hex Ed25519 public key. Passing an empty
  string fails closed with `QOR_ERR_VERIFY_FAILED` (`PINNED_PUBKEY_REQUIRED`).
- **Receipt scope:** `VerifyReceiptV0Json` verifies envelope signatures only
  (`"scope":"envelope_signatures_only"`). It does NOT replay match evidence or award a
  match-level trust status. Caller-pinned Ed25519 signers (`pinned_signers`, passed via the
  referee key pin) are separate from unpinned receipt-body player keys listed in
  `verified_signers`.
- **Sidecar parent binding:** `VerifySidecarV1Json` has no separate expected-parent
  parameter. Callers MUST compare `summary.parent_receipt_jcs_sha256` from the returned
  JSON against the verified receipt's `receipt_jcs_sha256` and inspect `verdict`.

## Standalone Mock Tests

From the plugin root, with assertions enabled, run:

```sh
src=Source/QorTimeVerify
cc -std=c99 -Wall -Wextra -Werror -I"$src/Public" -c Tests/mock_qor_core.c -o /tmp/qor_mock.o
c++ -std=c++17 -Wall -Wextra -Werror -I"$src/Public" "$src/Private/QorTimeVerifierCore.cpp" Tests/test_verifier_core.cpp /tmp/qor_mock.o -o /tmp/qor_test
/tmp/qor_test
```

## Real Static-Library C++17 E2E Test

After building `target/release-ffi/libqor_core.a`, link `QorTimeVerifierCore.cpp` directly
against the real Rust static library:

```sh
c++ -std=c++17 -Wall -Wextra -Werror \
  -DQORTIME_USE_EXTERNAL_ABI=1 \
  -Icrates/qor-verify-c/include \
  -Iplugins/ue5/QorTimeVerify/Source/QorTimeVerify/Public \
  plugins/ue5/QorTimeVerify/Source/QorTimeVerify/Private/QorTimeVerifierCore.cpp \
  plugins/ue5/QorTimeVerify/Tests/test_real_libqor_core.cpp \
  target/release-ffi/libqor_core.a -lpthread -ldl -lm \
  -o /tmp/test_real_libqor_core && /tmp/test_real_libqor_core
```
