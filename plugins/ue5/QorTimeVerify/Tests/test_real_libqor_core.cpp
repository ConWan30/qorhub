#include "QorTimeVerifierCore.h"

#include <cassert>
#include <cstdio>
#include <string>

int main() {
    const std::string ver = QorTimeVerifierCore::CoreVersion();
    assert(!ver.empty());
    assert(ver.find("qor_core") != std::string::npos);

    const std::string ref_pub = "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";
    const std::string sidecar_pub = "e8da63a40ca687c87cfce05cb24a786c7e75cc49c70db5573f026f1c6a86ceaa";
    const std::string expected_receipt_sha = "75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad";

    const std::string valid_receipt = R"JSON({"agreement":{"mismatches":[],"timelines_agree":null},"challenges":[],"checkpoints":{},"match":{"ended_ms":2,"game":"demo","match_id":"m1","mode":"single","platform":"pc","scorebug_profile":"test","started_ms":1},"players":[{"key_kind":"software","player_id":"p","pubkey":"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c","role":"home"}],"referee":{"key_id":"6a3803d5f059902a","key_kind":"local","pubkey":"8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394"},"result":{"away_score":0,"final_t_ms":2,"home_score":1,"method":"end_menu_read","quarter":1,"winner":"home"},"schema":"qor-receipt/v0","signals":{},"signatures":{"players":{"home":{"key_id":"34750f98bd59fcfc","sig":"215bb1698960257d090964c49350a50ff17c38122482ad0986dbedbe8f874509f704fbf46936a21ab52668664cc7bfd6576bad4c5127674028c85d599b474505"}},"referee":{"key_id":"6a3803d5f059902a","sig":"5454eec52ec3b8a8e554e6a268ebe6df394aa2405fe17c2558cd00d61752ba1a5cb34e34cab30d2508c2be08a38238792226f9a7555f24492ee3bd628e319008"}},"trust_tier":"single-\u0061ttested"})JSON";
    const std::string valid_sidecar = R"JSON({"clock_sync":{"drift_ppm":10,"hid_transport":"usb_0x01","warmup_frames_dropped":12},"correlations":{"haptics_rumble":{"confidence_bps":9500,"offset_us":100,"sample_count":12,"status":"PASS"},"hdmi_audio_onset":{"confidence_bps":9500,"offset_us":100,"sample_count":12,"status":"PASS"},"hid_inputs":{"confidence_bps":9500,"offset_us":100,"sample_count":12,"status":"PASS"},"hud_events":{"confidence_bps":9500,"offset_us":100,"sample_count":12,"status":"PASS"},"imu_volatile":{"confidence_bps":9500,"offset_us":100,"sample_count":12,"status":"PASS"},"optical_flow":{"confidence_bps":9500,"offset_us":100,"sample_count":12,"status":"PASS"}},"imu_privacy":{"ring_buffer_ms":1500,"zeroized":true},"key_id":"ed25519:e8da63a40ca687c87cfce05cb24a786c7e75cc49c70db5573f026f1c6a86ceaa","parent_receipt_jcs_sha256":"75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad","schema":"qortrio.sidecar.v1","sig":"27b3e146e6cc41c360a2ee1c72e5be8f708f9c1b6adf1adbc4ac9b4cc2aaf35af69be388fb8ba812f3ca13c3381a5337b5abf516fe996c98be1e493aefbc2f05"})JSON";

    // 1. Real signed qor-receipt/v0 -> PASS with caller-pinned referee pubkey
    const auto r_ok = QorTimeVerifierCore::VerifyReceiptV0(valid_receipt, ref_pub);
    assert(r_ok.ok);
    assert(r_ok.status == QOR_OK);
    const std::string expected_receipt_json =
        R"JSON({"match_id":"m1","ok":true,"receipt_jcs_sha256":"75d4f7239ec5d6b6e4cf6a32890e4754423202fbbd0ee3525d1902bdfb7031ad","schema":"qor-receipt/v0","scope":"envelope_signatures_only","verified_signers":["home","referee"]})JSON";
    assert(r_ok.payload_json == expected_receipt_json);
    assert(r_ok.payload_json.find("trust_tier") == std::string::npos);
    assert(r_ok.payload_json.find("VER\x49" "FIED") == std::string::npos);
    assert(r_ok.payload_json.find("g\x6f" "ld") == std::string::npos);

    // 2. Unpinned receipt -> FAIL closed
    const auto r_unpin = QorTimeVerifierCore::VerifyReceiptV0(valid_receipt, "");
    assert(!r_unpin.ok);
    assert(r_unpin.status == QOR_ERR_VERIFY_FAILED);
    assert(r_unpin.error_code == "QOR_ERR_VERIFY_FAILED");
    assert(r_unpin.payload_json.find("\"PINNED_PUBKEY_REQUIRED\"") != std::string::npos);

    // 3. Tampered receipt -> FAIL closed
    std::string tampered_receipt = valid_receipt;
    const auto score_pos = tampered_receipt.find("\"home_score\":1");
    assert(score_pos != std::string::npos);
    tampered_receipt.replace(score_pos, 14, "\"home_score\":9");
    const auto r_tamp = QorTimeVerifierCore::VerifyReceiptV0(tampered_receipt, ref_pub);
    assert(!r_tamp.ok);
    assert(r_tamp.status == QOR_ERR_VERIFY_FAILED);

    // 4. Real signed qortrio.sidecar.v1 -> PASS with caller-pinned pubkey and matching parent hash
    const auto s_ok = QorTimeVerifierCore::VerifySidecarV1(valid_sidecar, sidecar_pub);
    assert(s_ok.ok);
    assert(s_ok.status == QOR_OK);
    assert(s_ok.payload_json.find("\"verdict\":\"PASS\"") != std::string::npos);
    assert(s_ok.payload_json.find("\"parent_receipt_jcs_sha256\":\"" + expected_receipt_sha + "\"") != std::string::npos);

    // 5. Unpinned sidecar -> FAIL closed
    const auto s_unpin = QorTimeVerifierCore::VerifySidecarV1(valid_sidecar, "");
    assert(!s_unpin.ok);
    assert(s_unpin.status == QOR_ERR_VERIFY_FAILED);
    assert(s_unpin.error_code == "QOR_ERR_VERIFY_FAILED");
    assert(s_unpin.payload_json.find("\"PINNED_PUBKEY_REQUIRED\"") != std::string::npos);

    // 6. Tampered sidecar -> FAIL closed
    std::string tampered_sidecar = valid_sidecar;
    const auto sig_pos = tampered_sidecar.rfind("\"sig\":\"");
    assert(sig_pos != std::string::npos);
    tampered_sidecar[sig_pos + 7] = (tampered_sidecar[sig_pos + 7] == '0') ? '1' : '0';
    const auto s_tamp = QorTimeVerifierCore::VerifySidecarV1(tampered_sidecar, sidecar_pub);
    assert(!s_tamp.ok);
    assert(s_tamp.status == QOR_ERR_VERIFY_FAILED);

    std::printf("test_real_libqor_core PASS (%s)\n", ver.c_str());
    return 0;
}
