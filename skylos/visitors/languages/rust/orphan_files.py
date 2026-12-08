"""Unwired Rust source files in a closed Cargo module tree (SKY-E003)."""

from __future__ import annotations

from pathlib import Path

from skylos.constants import DEFAULT_EXCLUDE_FOLDERS
from skylos.deadcode.confidence import CONFIDENCE_CAPS

from .module_paths import has_unmodeled_module_path
from .project_model import walk_crate_modules

RULE_ID = "SKY-E003"
_ORPHAN_KIND = "orphan"
_ENTRY_BASENAMES = frozenset({"lib.rs", "main.rs", "build.rs"})
_NON_MODULE_DIRS = frozenset({"tests", "benches", "examples"})
_INCLUDE_MACROS = frozenset({"include", "include_str", "include_bytes"})


def _reached_files(project) -> set[Path]:
    reached: set[Path] = set()
    for path, modules in project.modules_by_file.items():
        if any(m.crate.package is not None and m.crate.kind != _ORPHAN_KIND for m in modules):
            reached.add(Path(path).resolve())
    for crate in project.crates:
        if crate.package is not None and crate.kind != _ORPHAN_KIND and crate.root_file is not None:
            reached.add(Path(crate.root_file).resolve())
    return reached


def _tree_has_unknown_module_source(root) -> bool:
    if root is None or root.has_error:
        return True
    stack = [root]
    while stack:
        node = stack.pop()
        if has_unmodeled_module_path(node):
            return True
        if node.type == "macro_invocation":
            macro = node.child_by_field_name("macro")
            if macro is not None and macro.text.decode("utf-8", "replace").rsplit("::", 1)[-1] in _INCLUDE_MACROS:
                return True
        stack.extend(node.named_children)
    return False


def _crate_module_tree_closed(project, crate) -> bool:
    checked_files: set[Path] = set()
    for module in walk_crate_modules(crate):
        if module is None or module.opaque:
            return False
        if module.file not in checked_files:
            checked_files.add(module.file)
            if _tree_has_unknown_module_source(project.source_tree(module.file)):
                return False
    return True


def _closed_package_src_dirs(project) -> list[tuple[Path, str]]:
    by_pkg: dict[Path, tuple[str, list]] = {}
    for crate in project.crates:
        pkg = crate.package
        if pkg is None or pkg.directory is None or crate.kind == _ORPHAN_KIND:
            continue
        src_dir = (Path(pkg.directory) / "src").resolve()
        if src_dir.is_dir():
            by_pkg.setdefault(src_dir, (pkg.name, []))[1].append(crate)
    closed: list[tuple[Path, str]] = []
    for src_dir, (pkg_name, crates) in by_pkg.items():
        if crates and all(_crate_module_tree_closed(project, c) for c in crates):
            closed.append((src_dir, pkg_name))
    return closed


def _scope_allows_orphan_scan(project, scope, errors) -> bool:
    if project is None or errors or scope.get("changed_files_only"):
        return False
    if scope.get("kind") not in {"repository_root", "repository_root_with_exclusions"}:
        return False
    if scope.get("scan_path") != str(project.root):
        return False
    excluded = set(scope.get("excluded_folders", ()))
    return excluded.issubset(DEFAULT_EXCLUDE_FOLDERS) and bool(project.complete and project.all_targets_scanned and project.crates)


def _owning_package(resolved: Path, src_dirs: list[tuple[Path, str]]) -> str | None:
    for src_dir, pkg_name in src_dirs:
        try:
            rel = resolved.relative_to(src_dir)
        except ValueError:
            continue
        if not any(part in _NON_MODULE_DIRS for part in rel.parts[:-1]):
            return pkg_name
    return None


def _orphan_finding(path: Path, owner_pkg: str) -> dict:
    return {
        "rule_id": RULE_ID,
        "type": "file",
        "name": path.name,
        "full_name": str(path),
        "simple_name": path.name,
        "file": str(path),
        "basename": path.name,
        "line": 1,
        "confidence": CONFIDENCE_CAPS["experimental_language"],
        "confidence_factors": ["experimental_language"],
        "severity": "MEDIUM",
        "category": "DEAD_CODE",
        "message": f"Unwired Rust source file '{path.name}' is not declared by any `mod` item in package '{owner_pkg}'.",
    }


def find_orphan_rust_files(files, project, scope, errors) -> list[dict]:
    """Flag `.rs` files under a Cargo package's `src/` never loaded by `mod`."""
    if not _scope_allows_orphan_scan(project, scope, errors):
        return []
    src_dirs = _closed_package_src_dirs(project)
    if not src_dirs:
        return []
    reached = _reached_files(project)
    findings: list[dict] = []
    for raw_file in files:
        path = Path(raw_file)
        if path.suffix.lower() != ".rs" or path.name in _ENTRY_BASENAMES:
            continue
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in reached:
            continue
        owner_pkg = _owning_package(resolved, src_dirs)
        if owner_pkg is not None:
            findings.append(_orphan_finding(path, owner_pkg))
    return findings
