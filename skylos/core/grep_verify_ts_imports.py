"""Import-binding provenance checks for TS/JS grep verification."""

from __future__ import annotations

import os
from collections import defaultdict
from pathlib import Path

from skylos.core.grep_verify_common import _grep_paths_equal
from skylos.core.js_ast import (
    DEFAULT_IMPORT,
    NAMESPACE_IMPORT,
    iter_import_clause_bindings,
    node_text,
    string_literal_value,
)


def _same_file(first: str, second: str) -> bool:
    if not first or not second:
        return False
    if _grep_paths_equal(first, second):
        return True
    try:
        return Path(first).resolve(strict=False) == Path(second).resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return False


def collect_import_sources(
    root_node, source: bytes
) -> dict[str, tuple[tuple[str, str], ...]]:
    """Map local imported identifier names to ``(module_specifier, imported_name)``."""
    by_local: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for child in root_node.named_children:
        if child.type != "import_statement":
            continue
        spec = string_literal_value(source, child.child_by_field_name("source"))
        if not spec:
            continue
        for part in child.named_children:
            if part.type == "import_clause":
                for binding in iter_import_clause_bindings(source, part):
                    by_local[binding.local].append((spec, binding.imported))
    return {name: tuple(entries) for name, entries in by_local.items()}


def _default_clause_names(clause, source: bytes) -> list[str]:
    names: list[str] = []
    for item in clause.named_children:
        if item.type != "export_specifier":
            continue
        alias_node = item.child_by_field_name("alias")
        name_node = item.child_by_field_name("name")
        if alias_node is None or name_node is None:
            continue
        alias_text = (
            string_literal_value(source, alias_node)
            if alias_node.type == "string"
            else node_text(source, alias_node)
        )
        if alias_text == "default" and (local := node_text(source, name_node)):
            names.append(local)
    return names


def _default_keyword_export_name(child, source: bytes) -> list[str]:
    val = child.child_by_field_name("value") or child.child_by_field_name("declaration")
    if val is None:
        return []
    target = val if val.type == "identifier" else val.child_by_field_name("name")
    text = node_text(source, target) if target is not None else ""
    return [text] if text else []


def _default_export_stmt_names(child, source: bytes) -> list[str]:
    if any(tok.type == "default" for tok in child.children):
        return _default_keyword_export_name(child, source)
    if child.child_by_field_name("source") is not None:
        return []
    out: list[str] = []
    for part in child.named_children:
        if part.type == "export_clause":
            out.extend(_default_clause_names(part, source))
    return out


def collect_default_export_names(root_node, source: bytes) -> frozenset[str]:
    """Collect local symbol names exported as the module's default export."""
    names: set[str] = set()
    for child in root_node.named_children:
        if child.type == "export_statement":
            names.update(_default_export_stmt_names(child, source))
    return frozenset(names)


def _resolve_import_target(spec: str, importer: str) -> str | None:
    if not spec:
        return None
    from skylos.visitors.languages.typescript.analysis import resolve_ts_module

    if spec.startswith("."):
        return resolve_ts_module(spec, importer)
    from skylos.visitors.languages.typescript.conventions import _enclosing_package_roots
    from skylos.visitors.languages.typescript.resolve import MonorepoResolver

    roots = _enclosing_package_roots(os.path.realpath(importer))
    if not roots:
        return None
    return MonorepoResolver(roots[-1]).resolve(spec, importer)


def _matches_imported_symbol(
    imported_name: str, simple_name: str, finding_file: str
) -> bool:
    if imported_name == NAMESPACE_IMPORT:
        return False
    if imported_name == DEFAULT_IMPORT:
        from skylos.core.grep_verify_ts_ast import _TsFileAstIndex

        finding_info = _TsFileAstIndex.get(finding_file)
        return finding_info is not None and simple_name in finding_info.default_export_names
    return imported_name == simple_name


def imports_finding_symbol(
    evidence_path: str,
    simple_name: str,
    bindings: tuple[tuple[str, str], ...],
    finding_file: str,
) -> bool:
    """Return True when ``evidence_path`` binds ``simple_name`` by importing it from ``finding_file``."""
    if not bindings or not finding_file:
        return False
    from skylos.visitors.languages.typescript.module_scope import is_ts_js_module_file

    if not is_ts_js_module_file(finding_file):
        return False
    for spec, imported_name in bindings:
        if not _matches_imported_symbol(imported_name, simple_name, finding_file):
            continue
        resolved = _resolve_import_target(spec, evidence_path)
        if resolved is not None and _same_file(resolved, finding_file):
            return True
    return False
