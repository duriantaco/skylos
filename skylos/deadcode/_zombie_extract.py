"""Language-aware production/test extraction facade for test-only zombie dead code."""

from __future__ import annotations

from pathlib import Path

from skylos.deadcode._zombie_common import LANG_PYTHON, ExtractedProject, ProdSymbol
from skylos.deadcode._zombie_polyglot import (
    extract_go_file,
    extract_rust_file,
    extract_ts_file,
    ts_library_profile,
)
from skylos.deadcode._zombie_py import (
    extract_python_file,
    py_reexported_names,
    python_is_library_project,
)

_TS_SUFFIXES = frozenset({".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs"})
_TS_DECL_SUFFIXES = (".d.ts", ".d.mts", ".d.cts")

__all__ = ["ExtractedProject", "ProdSymbol", "extract_project_for_zombies"]


def _extract_py_group(py_files: list[Path], root: Path, out: ExtractedProject) -> None:
    if not py_files:
        return
    py_lib, py_entries = python_is_library_project(root, py_files)
    if py_lib is None:
        out.incomplete_languages.add(LANG_PYTHON)
        return
    py_reexports = py_reexported_names(py_files, root)
    for p in py_files:
        extract_python_file(
            p,
            root,
            is_library=py_lib,
            entry_funcs=py_entries,
            reexported=py_reexports,
            out=out,
        )


def _extract_ts_group(ts_files: list[Path], root: Path, out: ExtractedProject) -> None:
    if not ts_files:
        return
    ts_lib, ts_entries = ts_library_profile(root)
    for p in ts_files:
        extract_ts_file(p, root, is_library=ts_lib, entry_paths=ts_entries, out=out)


def _extract_rs_group(
    rs_files: list[Path], root: Path, out: ExtractedProject, rust_project
) -> None:
    if not rs_files:
        return
    if rust_project is None:
        from skylos.visitors.languages.rust.project_model import build_project

        rust_project = build_project(root, rs_files)
    for p in rs_files:
        modules = rust_project.modules_of(p)
        rs_lib = not modules or any(m.crate.kind != "bin" for m in modules)
        extract_rust_file(p, root, is_library_crate=rs_lib, out=out)


def extract_project_for_zombies(
    files: list[Path], project_root: Path, *, rust_project=None
) -> ExtractedProject:
    """Extract production symbols, call tokens, and test references across languages."""
    out = ExtractedProject()
    _extract_py_group(
        [p for p in files if p.suffix.lower() in {".py", ".pyw"}], project_root, out
    )
    for p in files:
        if p.suffix.lower() == ".go":
            extract_go_file(p, project_root, out)
    _extract_ts_group(
        [
            p
            for p in files
            if p.suffix.lower() in _TS_SUFFIXES
            and not p.name.lower().endswith(_TS_DECL_SUFFIXES)
        ],
        project_root,
        out,
    )
    _extract_rs_group(
        [p for p in files if p.suffix.lower() == ".rs"], project_root, out, rust_project
    )
    return out
