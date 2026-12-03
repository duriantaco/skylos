use pyo3::prelude::*;

mod file_discovery;
mod clones;
mod cpd;
mod visitor; // future: AST visitor acceleration (stub — not yet wired)
mod coupling;
mod cycles;

/// Optional Rust accelerator for Skylos hot paths.
/// Build from source with `python -m pip install ./rust` from the repository root.
/// See rust/README.md for requirements and result differences.
#[pymodule]
fn skylos_fast(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(file_discovery::discover_files, m)?)?;
    m.add_function(wrap_pyfunction!(clones::detect_clone_pairs, m)?)?;
    m.add_function(wrap_pyfunction!(clones::compute_similarity, m)?)?;
    m.add_function(wrap_pyfunction!(cpd::find_duplicated_blocks, m)?)?;
    m.add(
        "DuplicationLimitExceeded",
        m.py().get_type::<cpd::DuplicationLimitExceeded>(),
    )?;
    m.add_function(wrap_pyfunction!(coupling::analyze_coupling, m)?)?;
    m.add_function(wrap_pyfunction!(cycles::find_cycles, m)?)?;
    Ok(())
}
