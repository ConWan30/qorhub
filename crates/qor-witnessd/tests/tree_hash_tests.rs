//! tree_hash: deterministic content-addressed roots, tamper detection,
//! symlink-escape refusal, and `tree:products` — plus receipt minting and
//! journal monotonicity (witness-side helpers live in the same crate).

use qor_verify_core::{empty_root, sha256_32};
use qor_witnessd::journal::Journal;
use qor_witnessd::receipt::{
    aborted_fields, mint_receipt_envelope, ReceiptFields, WitnessSigner, WITNESS_PAYLOAD_TYPE,
};
use qor_witnessd::tree_hash::{products_root, tree_root};
use qor_witnessd::WitnessError;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn tmpdir(tag: &str) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("qor-wit-{tag}-{n}"));
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn tree_root_deterministic_and_tamper_sensitive() {
    let dir = tmpdir("det");
    fs::create_dir_all(dir.join("src/deep")).unwrap();
    fs::write(dir.join("src/lib.rs"), b"fn main() {}\n").unwrap();
    fs::write(dir.join("src/deep/x.txt"), b"hello").unwrap();
    fs::write(dir.join("README.md"), b"docs\n").unwrap();

    let a = tree_root(&dir).unwrap();
    let b = tree_root(&dir).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.files, 3);
    assert_eq!(a.bytes, 13 + 5 + 5);

    // Any content drift changes the root.
    fs::write(dir.join("src/deep/x.txt"), b"helLo").unwrap();
    let c = tree_root(&dir).unwrap();
    assert_ne!(a.root, c.root);

    // A new file also changes the root.
    fs::write(dir.join("new.txt"), b"n").unwrap();
    assert_ne!(c.root, tree_root(&dir).unwrap().root);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn tree_root_empty_dir_is_empty_root() {
    let dir = tmpdir("empty");
    let r = tree_root(&dir).unwrap();
    assert_eq!(r.root, empty_root());
    assert_eq!(r.files, 0);
    fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn symlink_escape_is_refused() {
    use std::os::unix::fs::symlink;
    let dir = tmpdir("sym");
    let outside = tmpdir("outside");
    fs::write(outside.join("secret.txt"), b"host-secret").unwrap();
    fs::write(dir.join("ok.txt"), b"ok").unwrap();
    // Absolute symlink out of the measured root must abort, never follow.
    symlink(outside.join("secret.txt"), dir.join("link")).unwrap();
    let err = tree_root(&dir).unwrap_err();
    assert!(matches!(err, WitnessError::SymlinkEscape));
    // Even a relative-looking symlink is refused — no link is traversed.
    fs::remove_file(dir.join("link")).unwrap();
    symlink("ok.txt", dir.join("rel")).unwrap();
    assert!(matches!(
        tree_root(&dir).unwrap_err(),
        WitnessError::SymlinkEscape
    ));
    fs::remove_dir_all(&dir).ok();
    fs::remove_dir_all(&outside).ok();
}

#[test]
fn products_root_over_outputs() {
    let dir = tmpdir("prod");
    fs::write(dir.join("a.out"), b"aaa").unwrap();
    fs::write(dir.join("b.out"), b"bbb").unwrap();
    let r = products_root(&dir, &[dir.join("a.out"), dir.join("b.out")]).unwrap();
    assert_ne!(r, empty_root());
    // Order binds the product set — swapping leaves changes the root.
    let r2 = products_root(&dir, &[dir.join("b.out"), dir.join("a.out")]).unwrap();
    assert_ne!(r, r2);
    // Escape via `..` is refused.
    assert!(products_root(&dir, &[dir.join("../outside")]).is_err());
    fs::remove_dir_all(&dir).ok();
}

struct StubSigner;

impl WitnessSigner for StubSigner {
    fn alg(&self) -> &str {
        "mldsa65-ed25519-sha512"
    }
    fn keyid(&self) -> &str {
        "qorkey:sha256:0000000000000000000000000000000000000000000000000000000000000000"
    }
    fn sign(&self, pae: &[u8]) -> Result<Vec<u8>, WitnessError> {
        Ok(sha256_32(pae).to_vec()) // deterministic stub: sig = sha256(PAE)
    }
}

fn sample_fields(outcome: &'static str, exit: Option<i64>) -> ReceiptFields {
    ReceiptFields {
        tree_pre: sha256_32(b"pre"),
        tree_post: sha256_32(b"post"),
        tree_products: sha256_32(b"products"),
        argv: vec!["cargo".into(), "test".into()],
        exit_code: exit,
        stdout_sha256: sha256_32(b"out"),
        stderr_sha256: sha256_32(b"err"),
        mandate_sha256: sha256_32(b"mandate"),
        host_epoch: 41,
        epoch_hop_seq: 0,
        monotonic_source: "tpm2_nv_epoch",
        sandbox_profile: "bwrap-landlock-seccomp".into(),
        outcome,
    }
}

#[test]
fn minted_envelope_parses_as_dsse_v2() {
    let f = sample_fields("EXECUTED", Some(0));
    let (env, payload_sha) = mint_receipt_envelope(&f, &StubSigner).unwrap();
    let parsed = qor_verify_core::parse_envelope(&env).unwrap();
    assert_eq!(parsed.payload_type, WITNESS_PAYLOAD_TYPE);
    let sigs: Vec<_> = parsed.signature_iter().collect();
    assert_eq!(sigs.len(), 1);
    let sig = sigs[0].as_ref().unwrap();
    assert_eq!(sig.alg, "mldsa65-ed25519-sha512");
    // Payload decodes back to canonical receipt JSON whose sha matches.
    let mut buf = vec![0u8; qor_verify_core::b64url_decoded_len(parsed.payload_b64.as_bytes()).unwrap()];
    let n = qor_verify_core::b64url_decode(parsed.payload_b64.as_bytes(), &mut buf).unwrap();
    assert_eq!(sha256_32(&buf[..n]), payload_sha);
}

#[test]
fn aborted_receipt_mints_with_null_exit() {
    let dir = tmpdir("abort");
    fs::write(dir.join("x"), b"x").unwrap();
    let pre = tree_root(&dir).unwrap();
    let f = aborted_fields(
        &pre,
        &["rm".into(), "-rf".into()],
        sha256_32(b"mandate"),
        41,
        0,
        "software_journal_anchor_required",
        "lpac-jobobject",
    );
    let (env, _) = mint_receipt_envelope(&f, &StubSigner).unwrap();
    assert!(qor_verify_core::parse_envelope(&env).is_ok());
    assert_eq!(f.outcome, "MANDATE_VIOLATION_ABORTED");
    assert_eq!(f.exit_code, None);
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn journal_is_monotonic_and_persistent() {
    let dir = tmpdir("journal");
    let path = dir.join("journal.log");
    let sha = format!("{:064x}", 0xab);
    {
        let mut j = Journal::open(&path, 41).unwrap();
        let e0 = j.append(&sha).unwrap();
        assert_eq!((e0.host_epoch, e0.epoch_hop_seq), (41, 0));
        let e1 = j.append(&sha).unwrap();
        assert_eq!(e1.epoch_hop_seq, 1);
        j.set_epoch(42).unwrap();
        let e2 = j.append(&sha).unwrap();
        assert_eq!((e2.host_epoch, e2.epoch_hop_seq), (42, 0));
        // Epoch never moves backward.
        assert!(matches!(
            j.set_epoch(42),
            Err(WitnessError::MonotonicRollback)
        ));
        assert!(matches!(
            j.set_epoch(41),
            Err(WitnessError::MonotonicRollback)
        ));
    }
    // Reopen: cursor resumes at the persisted tail.
    let mut j = Journal::open(&path, 99).unwrap();
    assert_eq!(j.cursor(), (42, 0));
    let e = j.append(&sha).unwrap();
    assert_eq!((e.host_epoch, e.epoch_hop_seq), (42, 1));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn journal_rejects_rollback_corruption() {
    let dir = tmpdir("jr");
    let path = dir.join("journal.log");
    // Hand-written non-monotonic tail: seq jumps 0 -> 2 inside epoch 1.
    fs::write(
        &path,
        concat!(
            "{\"epoch_hop_seq\":0,\"host_epoch\":\"1\",\"receipt_sha256\":\"",
            "0000000000000000000000000000000000000000000000000000000000000000\"}\n",
            "{\"epoch_hop_seq\":2,\"host_epoch\":\"1\",\"receipt_sha256\":\"",
            "0000000000000000000000000000000000000000000000000000000000000000\"}\n"
        ),
    )
    .unwrap();
    assert!(matches!(
        Journal::open(&path, 1).unwrap_err(),
        WitnessError::MonotonicRollback
    ));
    fs::remove_dir_all(&dir).ok();
}
