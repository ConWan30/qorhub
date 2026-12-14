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
    Ok(())
}
