//! seedlab-ffi — PyO3 bridge (Boundary A: in-process, Arrow IPC only).
//!
//! With default features this crate compiles as a stub so the workspace
//! builds without Python. Build the real extension with maturin:
//!   cd crates/ffi && maturin develop --release --features extension-module
//!
//! Python must call through `seedlab_ml._native_io` — always Arrow IPC bytes,
//! never pickle, never row-JSON.

#[cfg(feature = "extension-module")]
mod py {
    use pyo3::prelude::*;
    use pyo3::types::{PyBytes, PyModule};
    use pyo3::Bound;
    use seedlab_core::traits::Window;

    #[pyfunction]
    fn contract_version() -> &'static str {
        seedlab_core::CONTRACT_VERSION
    }

    /// Replay `n` generation events for `spec_id` in `env_json`, returning
    /// Arrow IPC stream bytes (schema + one record batch). GIL released.
    #[pyfunction]
    fn replay_arrow(py: Python<'_>, spec_id: &str, env_json: &str, n: u64) -> PyResult<Py<PyBytes>> {
        py.allow_threads(|| {
            let entry = seedlab_zoo::lookup(spec_id)
                .ok_or_else(|| pyo3::exceptions::PyKeyError::new_err(format!("unknown spec {spec_id}")))?;
            let env: seedlab_core::traits::Env = serde_json::from_str(env_json)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
            let traces = entry
                .generator
                .replay(&env, if n == 1 { Window::Instant } else { Window::Stream(n as u32) })
                .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;

            // Arrow IPC serialization. Traces are flattened to columns.
            let ids: Vec<String> = traces.iter().map(|t| t.id.to_string()).collect();
            let raws: Vec<Vec<u8>> = traces.iter().map(|t| t.raw.clone()).collect();
            let keyspaces: Vec<f64> = traces.iter().map(|t| t.keyspace_bits_forward).collect();
            let env_hashes: Vec<String> = traces.iter().map(|t| t.env_hash.to_string()).collect();

            let batch = arrow::record_batch::RecordBatch::try_new(
                std::sync::Arc::new(arrow::datatypes::Schema::new(vec![
                    arrow::datatypes::Field::new("trace_id", arrow::datatypes::DataType::Utf8, false),
                    arrow::datatypes::Field::new("raw", arrow::datatypes::DataType::Binary, false),
                    arrow::datatypes::Field::new(
                        "keyspace_bits_forward",
                        arrow::datatypes::DataType::Float64,
                        false,
                    ),
                    arrow::datatypes::Field::new("env_hash", arrow::datatypes::DataType::Utf8, false),
                ])),
                vec![
                    std::sync::Arc::new(arrow::array::StringArray::from(ids)),
                    std::sync::Arc::new(arrow::array::BinaryArray::from_vec(raws)),
                    std::sync::Arc::new(arrow::array::Float64Array::from(keyspaces)),
                    std::sync::Arc::new(arrow::array::StringArray::from(env_hashes)),
                ],
            )
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;

            let mut buf = Vec::new();
            {
                let mut writer = arrow::ipc::writer::StreamWriter::new(&mut buf, None);
                let schema = batch.schema();
                writer
                    .write(&schema)
                    .and_then(|_| writer.write(&batch))
                    .and_then(|_| writer.finish())
                    .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))?;
            }
            Ok(PyBytes::new(py, &buf).unbind())
        })
    }

    #[pymodule]
    fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add("CONTRACT_VERSION", contract_version())?;
        m.add_function(wrap_pyfunction!(replay_arrow, m)?)?;
        Ok(())
    }
}

/// Without the extension feature: an honest stub.
#[cfg(not(feature = "extension-module"))]
pub const EXTENSION_BUILT: bool = false;

#[cfg(test)]
mod tests {
    #[test]
    fn stub_reports_not_built() {
        #[cfg(not(feature = "extension-module"))]
        assert!(!super::EXTENSION_BUILT);
    }
}
