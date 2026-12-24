//! T-0281 QorStream leg: emit and structurally check an optional
//! `c2pa.hash.bmff.v2/v3` sidecar manifest for a scrubbed clip.

use qor_trio_showcase::*;
use qor_verify_core::VerifyError;
use sha2::{Digest, Sha256};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn digest64(label: &str) -> String {
    hex(&Sha256::digest(label.as_bytes()))
}

fn sample_boxes() -> Vec<BmffBoxHash> {
    ["ftyp", "free", "moov", "moov/mvex", "mdat"]
        .iter()
        .map(|p| BmffBoxHash {
            path: format!("/{p}"),
            sha256_hex: digest64(&format!("qorstream.synthetic.box.{p}")),
        })
        .collect()
}

fn sample_sidecar(label: &str) -> String {
    emit_c2pa_sidecar(
        label,
        &digest64("qorstream.synthetic.clip"),
        &sample_boxes(),
        &["/uuid[1]", "/moov/trak[0]/uuid[0]"],
        Some("qormoment showcase sidecar"),
        Some(1_767_225_600_000),
    )
}

#[test]
fn emit_and_check_roundtrip_v2_and_v3() {
    for label in [C2PA_LABEL_V2, C2PA_LABEL_V3] {
        let json = sample_sidecar(label);
        let summary = check_c2pa_sidecar(json.as_bytes(), None).expect("sidecar checks out");
        assert_eq!(summary.manifest_label, label);
        assert_eq!(summary.asset_sha256, digest64("qorstream.synthetic.clip"));
        assert_eq!(summary.box_count, 5);
        assert_eq!(summary.exclusion_count, 2);
    }
}

#[test]
fn asset_binding_pinned() {
    let json = sample_sidecar(C2PA_LABEL_V3);
    let want = digest64("qorstream.synthetic.clip");
    check_c2pa_sidecar(json.as_bytes(), Some(&want)).expect("pinned asset digest matches");

    let other = digest64("different-asset");
    assert_eq!(
        check_c2pa_sidecar(json.as_bytes(), Some(&other)),
        Err(VerifyError::ParentHashMismatch)
    );
    assert_eq!(
        check_c2pa_sidecar(json.as_bytes(), Some("not-hex")),
        Err(VerifyError::PinnedParentInvalid)
    );
}

#[test]
fn structural_negatives_fail_closed() {
    let json = sample_sidecar(C2PA_LABEL_V3);

    // Unregistered manifest label generation.
    let bad_label = json.replace("\"manifest_label\":\"c2pa.hash.bmff.v3\"", "\"manifest_label\":\"c2pa.hash.bmff.v9\"");
    assert_eq!(
        check_c2pa_sidecar(bad_label.as_bytes(), None),
        Err(VerifyError::SidecarSchemaInvalid)
    );

    // Only sha256 is admitted.
    let bad_alg = json.replace("\"alg\":\"sha256\"", "\"alg\":\"sha512\"");
    assert_eq!(
        check_c2pa_sidecar(bad_alg.as_bytes(), None),
        Err(VerifyError::SidecarSchemaInvalid)
    );

    // Empty box list.
    let empty_boxes = emit_c2pa_sidecar(
        C2PA_LABEL_V3,
        &digest64("asset"),
        &[],
        &["/uuid[1]"],
        None,
        None,
    );
    assert_eq!(
        check_c2pa_sidecar(empty_boxes.as_bytes(), None),
        Err(VerifyError::SidecarSchemaInvalid)
    );

    // Missing exclusions (manifest box must exclude itself).
    let no_excl = emit_c2pa_sidecar(C2PA_LABEL_V3, &digest64("asset"), &sample_boxes(), &[], None, None);
    assert_eq!(
        check_c2pa_sidecar(no_excl.as_bytes(), None),
        Err(VerifyError::SidecarSchemaInvalid)
    );

    // Nonempty, well-formed exclusions that never cover the manifest's
    // own top-level uuid box: unrelated paths are rejected the same
    // way as missing exclusions.
    for xpaths in [
        &["/free[0]", "/mdat[0]"][..],
        &["/moov/trak[0]/uuid[0]"][..], // nested uuid names another box
        &["/uuidx[0]"][..],             // prefix look-alike
    ] {
        let unrelated = emit_c2pa_sidecar(
            C2PA_LABEL_V3,
            &digest64("asset"),
            &sample_boxes(),
            xpaths,
            None,
            None,
        );
        assert_eq!(
            check_c2pa_sidecar(unrelated.as_bytes(), None),
            Err(VerifyError::SidecarSchemaInvalid),
            "exclusions {xpaths:?} must not satisfy the manifest-box gate"
        );
    }

    // A bare top-level `/uuid` exclusion does satisfy the gate.
    let bare_uuid = emit_c2pa_sidecar(
        C2PA_LABEL_V3,
        &digest64("asset"),
        &sample_boxes(),
        &["/uuid"],
        None,
        None,
    );
    check_c2pa_sidecar(bare_uuid.as_bytes(), None).expect("bare /uuid covers the manifest box");

    // Relative (non-absolute) box path.
    let rel = emit_c2pa_sidecar(
        C2PA_LABEL_V3,
        &digest64("asset"),
        &[BmffBoxHash { path: "moov".to_string(), sha256_hex: digest64("x") }],
        &["/uuid[1]"],
        None,
        None,
    );
    assert_eq!(
        check_c2pa_sidecar(rel.as_bytes(), None),
        Err(VerifyError::SidecarSchemaInvalid)
    );

    // Duplicate box paths.
    let mut dup = sample_boxes();
    dup.push(dup[0].clone());
    let dup_json = emit_c2pa_sidecar(
        C2PA_LABEL_V3,
        &digest64("asset"),
        &dup,
        &["/uuid[1]"],
        None,
        None,
    );
    assert_eq!(
        check_c2pa_sidecar(dup_json.as_bytes(), None),
        Err(VerifyError::SidecarSchemaInvalid)
    );

    // Short digest inside a box entry.
    let bad_hex = json.replace(
        &format!("\"sha256\":\"{}\"", digest64("qorstream.synthetic.box.ftyp")),
        "\"sha256\":\"00\"",
    );
    assert_eq!(
        check_c2pa_sidecar(bad_hex.as_bytes(), None),
        Err(VerifyError::SidecarSchemaInvalid)
    );

    // Extra top-level member (inserted in canonical position so the
    // closed-set gate — not the key-order gate — is what rejects it).
    let extra = json.replace(
        "\"manifest_label\":",
        "\"extra\":1,\"manifest_label\":",
    );
    assert_eq!(
        check_c2pa_sidecar(extra.as_bytes(), None),
        Err(VerifyError::SidecarSchemaInvalid)
    );

    // Non-canonical member order (schema before manifest_label? keys
    // must sort) — swap order of two adjacent members breaks JCS-v2.
    let reordered = json.replace(
        "\"manifest_label\":\"c2pa.hash.bmff.v3\",\"name\":\"qormoment showcase sidecar\",\"schema\":\"qorstream.c2pa_sidecar.v1\"",
        "\"schema\":\"qorstream.c2pa_sidecar.v1\",\"manifest_label\":\"c2pa.hash.bmff.v3\",\"name\":\"qormoment showcase sidecar\"",
    );
    assert_eq!(
        check_c2pa_sidecar(reordered.as_bytes(), None),
        Err(VerifyError::KeyOrderInvalid)
    );
}
