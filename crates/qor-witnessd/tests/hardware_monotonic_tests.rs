//! hardware: epoch-batched TPM 2.0 NV counters (bounded 1-step crash
//! recovery), the Windows 11 `TPM_E_COMMAND_BLOCKED` CNG fallback label,
//! and IETF EAT (RFC 9711) TEE binding hooks — plus the journal
//! integration that proves the two layers chain.

use qor_verify_core::sha256_32;
use qor_witnessd::hardware::eat_rfc9711::{
    eat_nonce, expected_report_data, verify_report_binding, TeePlatform,
};
use qor_witnessd::hardware::tpm_epoch::{
    check_recovery, EpochCounter, MemNvBackend, MAX_EPOCH_BATCH, MIN_EPOCH_BATCH,
};
use qor_witnessd::hardware::windows_cng::{
    select_monotonic_source, MonotonicSource, TPM_E_COMMAND_BLOCKED,
    SOFTWARE_JOURNAL_ANCHOR_REQUIRED, TPM_NV_COUNTER,
};
use qor_witnessd::hardware::{HardwareError, FAIL_ROLLBACK_DETECTED};
use qor_witnessd::journal::Journal;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn tmpdir(tag: &str) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("qor-hw-{tag}-{n}"));
    fs::create_dir_all(&d).unwrap();
    d
}

fn digest_of(i: u64) -> String {
    sha256_32(&i.to_le_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn epoch_batch_window_enforced() {
    // The spec window is 100–500 commands per NV increment — outside
    // fails closed, on the boundary succeeds.
    match EpochCounter::boot(MemNvBackend::new(0), 0, MIN_EPOCH_BATCH - 1) {
        Err(HardwareError::BadEpochBatch(b)) => assert_eq!(b, 99),
        _ => panic!("batch < 100 must fail closed"),
    }
    match EpochCounter::boot(MemNvBackend::new(0), 0, MAX_EPOCH_BATCH + 1) {
        Err(HardwareError::BadEpochBatch(b)) => assert_eq!(b, 501),
        _ => panic!("batch > 500 must fail closed"),
    }
    assert!(EpochCounter::boot(MemNvBackend::new(0), 0, 100).is_ok());
    assert!(EpochCounter::boot(MemNvBackend::new(0), 0, 500).is_ok());
}

#[test]
fn epoch_nv_increment_cadence() {
    // Fresh device (nv = 0), empty journal (epoch 0): boot increments
    // once, then one increment per `batch` commands — nothing else.
    let mut ec = EpochCounter::boot(MemNvBackend::new(0), 0, 100).unwrap();
    assert_eq!(ec.epoch(), 1, "boot increment lands epoch 1");
    assert_eq!(ec.nv_now().unwrap(), 1);
    assert_eq!(ec.hops_in_epoch(), 0);

    let mut sealed = 0u64;
    for _ in 0..250 {
        if ec.record_command().unwrap() {
            sealed += 1;
        }
    }
    assert_eq!(sealed, 2, "250 commands at batch 100 seals 2 epochs");
    assert_eq!(ec.epoch(), 3, "1 boot + 2 batch increments");
    assert_eq!(ec.nv_now().unwrap(), 3);
    assert_eq!(ec.hops_in_epoch(), 50);
}

#[test]
fn recovery_bounded_one_step_window() {
    // In-sync and exactly-one-ahead are the only accepted states.
    assert!(check_recovery(0, 0).is_ok());
    assert!(check_recovery(5, 5).is_ok());
    assert!(check_recovery(6, 5).is_ok());

    // Backward gap: journal claims more than hardware ever sealed.
    let e = check_recovery(4, 5).unwrap_err();
    assert_eq!(e.verdict(), FAIL_ROLLBACK_DETECTED);
    assert!(e.to_string().contains(FAIL_ROLLBACK_DETECTED));

    // Forward jump > 1: hardware ran ahead — unbounded state loss.
    let e = check_recovery(7, 5).unwrap_err();
    assert_eq!(e.verdict(), FAIL_ROLLBACK_DETECTED);
    let e = check_recovery(100, 5).unwrap_err();
    assert_eq!(e.verdict(), FAIL_ROLLBACK_DETECTED);
}

#[test]
fn rollback_gap_fails_closed_on_boot() {
    // Backward: journal says epoch 5, platform counter only reached 3.
    match EpochCounter::boot(MemNvBackend::new(3), 5, 100) {
        Err(HardwareError::RollbackDetected {
            nv_counter,
            journaled_epoch,
        }) => {
            assert_eq!(nv_counter, 3);
            assert_eq!(journaled_epoch, 5);
        }
        _ => panic!("backward gap must FAIL_ROLLBACK_DETECTED"),
    }

    // Forward jump > 1: NV at 7 while the journal only recorded 5.
    match EpochCounter::boot(MemNvBackend::new(7), 5, 100) {
        Err(HardwareError::RollbackDetected {
            nv_counter,
            journaled_epoch,
        }) => {
            assert_eq!(nv_counter, 7);
            assert_eq!(journaled_epoch, 5);
        }
        _ => panic!("forward jump > 1 must FAIL_ROLLBACK_DETECTED"),
    }

    // Exactly +1 is the recoverable crash window (NV inc committed,
    // journal epoch write lost) — boot then lands the next epoch.
    let ec = EpochCounter::boot(MemNvBackend::new(6), 5, 100).unwrap();
    assert_eq!(ec.epoch(), 7);
}

#[test]
fn epoch_journal_integration_and_reopen() {
    let dir = tmpdir("epoch");
    let path = dir.join("witness.journal");

    // Boot a fresh counter + journal; drive 210 commands at batch 100.
    let mut ec = EpochCounter::boot(MemNvBackend::new(0), 0, 100).unwrap();
    let mut j = Journal::open(&path, ec.epoch()).unwrap();
    let mut sealed = Vec::new();
    for i in 0..210u64 {
        let e = j.append(&digest_of(i)).unwrap();
        assert_eq!(e.host_epoch, ec.epoch());
        if ec.record_command().unwrap() {
            j.set_epoch(ec.epoch()).unwrap();
            sealed.push(ec.epoch());
        }
    }
    assert_eq!(sealed, vec![2, 3], "two epoch boundaries sealed");
    // Epoch 3 holds commands 200..=209 → hop seqs 0..=9.
    assert_eq!(j.cursor(), (3, 9));

    // Clean reopen + reboot: NV 3 == journaled 3 → recover → epoch 4.
    let mut ec = EpochCounter::boot(MemNvBackend::new(3), j.cursor().0, 100).unwrap();
    assert_eq!(ec.epoch(), 4);
    let mut j = Journal::open(&path, j.cursor().0).unwrap();
    j.set_epoch(ec.epoch()).unwrap();
    let e = j.append(&digest_of(999)).unwrap();
    assert_eq!((e.host_epoch, e.epoch_hop_seq), (4, 0));

    // Platform rollback underneath a live counter is visible on nv_now.
    ec.backend_mut().corrupt(1);
    assert_eq!(ec.nv_now().unwrap(), 1);

    // And boot-time recovery still refuses the rollback.
    match EpochCounter::boot(MemNvBackend::new(2), j.cursor().0, 100) {
        Err(HardwareError::RollbackDetected { .. }) => {}
        _ => panic!("platform rollback must fail closed on boot"),
    }
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn tbs_blocked_degrades_to_journal_anchor_label() {
    // Provisioned NV counter → hardware tier claims anti-rollback.
    let s = select_monotonic_source(Ok(())).unwrap();
    assert_eq!(s, MonotonicSource::TpmNvCounter);
    assert_eq!(s.as_str(), TPM_NV_COUNTER);
    assert!(s.claims_hardware_antirollback());

    // Windows 11 TBS block → dual-tier fallback with the explicit
    // downgrade label — never a hardware claim.
    let s = select_monotonic_source(Err(TPM_E_COMMAND_BLOCKED)).unwrap();
    assert_eq!(s, MonotonicSource::SoftwareJournalAnchorRequired);
    assert_eq!(s.as_str(), "software_journal_anchor_required");
    assert_eq!(s.as_str(), SOFTWARE_JOURNAL_ANCHOR_REQUIRED);
    assert!(!s.claims_hardware_antirollback());

    // Any other provisioning error fails closed — no silent downgrade.
    const E_ACCESSDENIED: i32 = -2147024891; // 0x80070005
    match select_monotonic_source(Err(E_ACCESSDENIED)) {
        Err(HardwareError::Cng(_, hr)) => assert_eq!(hr, E_ACCESSDENIED),
        _ => panic!("unexpected provisioning error must fail closed"),
    }
}

#[test]
fn eat_binding_layout_and_verify() {
    assert_eq!(TeePlatform::Tdx.report_data_capacity(), 64);
    assert_eq!(TeePlatform::SevSnp.report_data_capacity(), 64);
    assert_eq!(TeePlatform::Nitro.report_data_capacity(), 1024);
    for p in [TeePlatform::Tdx, TeePlatform::SevSnp, TeePlatform::Nitro] {
        assert_eq!(TeePlatform::parse(p.as_str()), Some(p));
        let pk = sha256_32(b"ephemeral-pq-witness-pubkey");
        let rd = expected_report_data(p, &pk);
        // Layout: 32B nonce at offset 0, zeros out to capacity.
        assert_eq!(rd.len(), p.report_data_capacity());
        assert_eq!(&rd[..32], &eat_nonce(p, &pk));
        assert!(rd[32..].iter().all(|b| *b == 0));
        // Round-trip returns the nonce for the receipt.
        assert_eq!(verify_report_binding(p, &pk, &rd).unwrap(), eat_nonce(p, &pk));
        // Wrong key, tampered byte, truncation, nonzero padding → reject.
        assert!(verify_report_binding(p, &sha256_32(b"other-key"), &rd).is_err());
        let mut bad = rd.clone();
        bad[0] ^= 1;
        assert!(verify_report_binding(p, &pk, &bad).is_err());
        assert!(verify_report_binding(p, &pk, &rd[..rd.len() - 1]).is_err());
        let mut bad = rd.clone();
        *bad.last_mut().unwrap() = 1;
        assert!(verify_report_binding(p, &pk, &bad).is_err());
    }
    // Cross-platform replay: a TDX commitment must not verify as Nitro.
    let pk = sha256_32(b"ephemeral-pq-witness-pubkey");
    let tdx = expected_report_data(TeePlatform::Tdx, &pk);
    assert!(verify_report_binding(TeePlatform::Nitro, &pk, &tdx).is_err());
    assert!(verify_report_binding(TeePlatform::SevSnp, &pk, &tdx).is_err());
    // Unknown platform labels reject.
    assert_eq!(TeePlatform::parse("sgx"), None);
}

/// Live TPM KSP path (Windows only — the machine must present a real
/// TPM 2.0): create a persisted non-exportable P-256 key in the Platform
/// provider, sign, then delete it.
#[cfg(target_os = "windows")]
#[test]
fn cng_tpm_ksp_key_signs_sha256() {
    use qor_witnessd::hardware::windows_cng::CngTpmKey;

    let name = format!("qor-witnessd-t0269-test-{}", std::process::id());
    let key = CngTpmKey::open_or_create(&name).unwrap();
    let digest = sha256_32(b"qor eat bind test");
    let sig = key.sign_sha256(&digest).unwrap();
    assert_eq!(sig.len(), 64, "ECDSA P-256 raw r||s signature");
    assert!(sig.iter().any(|b| *b != 0));
    // Reopen proves persistence across handle closes.
    drop(key);
    let key = CngTpmKey::open_or_create(&name).unwrap();
    key.delete().unwrap();
}

#[cfg(not(target_os = "windows"))]
#[test]
fn cng_ksp_fails_closed_off_windows() {
    use qor_witnessd::hardware::windows_cng::CngTpmKey;

    match CngTpmKey::open_or_create("qor-witnessd-test") {
        Err(HardwareError::Unsupported(_)) => {}
        _ => panic!("CNG KSP must fail closed off Windows"),
    }
}
