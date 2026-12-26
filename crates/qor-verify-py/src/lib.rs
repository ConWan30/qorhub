// PyO3 macro expansion uses unsafe internally; this crate has zero manual unsafe blocks.
#![cfg(not(target_arch = "wasm32"))]
#![deny(unsafe_code)]

use pyo3::prelude::*;

fn json_to_py(py: Python<'_>, text: &str) -> PyResult<Py<PyAny>> {
    let loads = PyModule::import(py, "json")?.getattr("loads")?;
    Ok(loads.call1((text,))?.unbind())
}

#[pyfunction]
fn canonicalize_jcs(py: Python<'_>, input: &str) -> PyResult<Py<PyAny>> {
    json_to_py(py, &qor_verify_wasm::canonicalize_jcs(input))
}

#[pyfunction]
fn verify_log_chain(py: Python<'_>, log_jsonl: &str) -> PyResult<Py<PyAny>> {
    json_to_py(py, &qor_verify_wasm::verify_log_chain(log_jsonl))
}

#[pyfunction]
fn verify_log_chain_pinned(
    py: Python<'_>,
    log_jsonl: &str,
    pinned_role_keys_json: &str,
) -> PyResult<Py<PyAny>> {
    json_to_py(
        py,
        &qor_verify_wasm::verify_log_chain_pinned(log_jsonl, pinned_role_keys_json),
    )
}

#[pyfunction]
fn run_conformance_vectors(py: Python<'_>, vectors_json: &str) -> PyResult<Py<PyAny>> {
    json_to_py(py, &qor_verify_wasm::run_conformance_vectors(vectors_json))
}

#[pyfunction]
fn verify_sidecar_v1(
    sidecar_json: &str,
    expected_parent_sha256: &str,
    pinned_pubkey_hex: &str,
) -> String {
    qor_verify_wasm::verify_sidecar_v1(sidecar_json, expected_parent_sha256, pinned_pubkey_hex)
}

#[pyfunction]
fn verify_receipt_v0_pinned(receipt_json: &str, pins_json: &str) -> String {
    qor_verify_wasm::verify_receipt_v0_pinned(receipt_json, pins_json)
}

#[pyfunction]
fn verify_hash_stamp_v1_pinned(stamp_json: &str, pinned_pubkey_hex: &str) -> String {
    qor_verify_wasm::verify_hash_stamp_v1_pinned(stamp_json, pinned_pubkey_hex)
}

#[pyfunction]
fn verify_bundle_v1_pinned(bundle_json: &str, manifest_json: &str) -> String {
    qor_verify_wasm::verify_bundle_v1_pinned(bundle_json, manifest_json)
}

// ---- QorHub v2 kernel projections (delegate to qor_verify_wasm) ---------

#[pyfunction]
fn canonicalize_jcs_v2(py: Python<'_>, input: &str) -> PyResult<Py<PyAny>> {
    json_to_py(py, &qor_verify_wasm::canonicalize_jcs_v2(input))
}

#[pyfunction]
fn verify_signature_v2(
    py: Python<'_>,
    alg_id: u16,
    pk_hex: &str,
    msg_hex: &str,
    ctx_hex: &str,
    sig_hex: &str,
) -> PyResult<Py<PyAny>> {
    json_to_py(
        py,
        &qor_verify_wasm::verify_signature_v2(alg_id, pk_hex, msg_hex, ctx_hex, sig_hex),
    )
}

#[pyfunction]
fn derive_verdict_v2(py: Python<'_>, record_json: &str) -> PyResult<Py<PyAny>> {
    json_to_py(py, &qor_verify_wasm::derive_verdict_v2(record_json))
}

#[pyfunction]
fn merkle_root_v2(py: Python<'_>, leaves_json: &str) -> PyResult<Py<PyAny>> {
    json_to_py(py, &qor_verify_wasm::merkle_root_v2(leaves_json))
}

#[pyfunction]
fn evaluate_vector_v2(
    py: Python<'_>,
    name: &str,
    corpus_json: &str,
) -> PyResult<Py<PyAny>> {
    json_to_py(py, &qor_verify_wasm::evaluate_vector_v2(name, corpus_json))
}

#[pyfunction]
fn run_conformance_vectors_v2(py: Python<'_>, corpus_json: &str) -> PyResult<Py<PyAny>> {
    json_to_py(py, &qor_verify_wasm::run_conformance_vectors_v2(corpus_json))
}

#[pyfunction]
fn run_adversarial_vectors_v1(py: Python<'_>, corpus_json: &str) -> PyResult<Py<PyAny>> {
    json_to_py(py, &qor_verify_wasm::run_adversarial_vectors_v1(corpus_json))
}

#[pyfunction]
fn verify_sd_jwt_v2(
    py: Python<'_>,
    presentation: &str,
    issuer_alg_id: u16,
    issuer_pk_hex: &str,
    kb_json: &str,
) -> PyResult<Py<PyAny>> {
    json_to_py(
        py,
        &qor_verify_wasm::verify_sd_jwt_v2(presentation, issuer_alg_id, issuer_pk_hex, kb_json),
    )
}

#[pymodule]
fn qorhub_verify_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(canonicalize_jcs, m)?)?;
    m.add_function(wrap_pyfunction!(verify_log_chain, m)?)?;
    m.add_function(wrap_pyfunction!(verify_log_chain_pinned, m)?)?;
    m.add_function(wrap_pyfunction!(run_conformance_vectors, m)?)?;
    m.add_function(wrap_pyfunction!(verify_sidecar_v1, m)?)?;
    m.add_function(wrap_pyfunction!(verify_receipt_v0_pinned, m)?)?;
    m.add_function(wrap_pyfunction!(verify_hash_stamp_v1_pinned, m)?)?;
    m.add_function(wrap_pyfunction!(verify_bundle_v1_pinned, m)?)?;
    m.add_function(wrap_pyfunction!(canonicalize_jcs_v2, m)?)?;
    m.add_function(wrap_pyfunction!(verify_signature_v2, m)?)?;
    m.add_function(wrap_pyfunction!(derive_verdict_v2, m)?)?;
    m.add_function(wrap_pyfunction!(merkle_root_v2, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_vector_v2, m)?)?;
    m.add_function(wrap_pyfunction!(run_conformance_vectors_v2, m)?)?;
    m.add_function(wrap_pyfunction!(run_adversarial_vectors_v1, m)?)?;
    m.add_function(wrap_pyfunction!(verify_sd_jwt_v2, m)?)?;
    Ok(())
}
