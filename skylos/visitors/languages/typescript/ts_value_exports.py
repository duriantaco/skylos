"""Resolve runtime value exports vs type-only aliases across local TS/JS modules."""

from __future__ import annotations

import os
import stat
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from skylos.core.js_ast import (
    NAMESPACE_IMPORT,
    is_type_only,
    iter_import_clause_bindings,
    node_text,
    string_literal_value,
)

from .conventions import _enclosing_package_roots

_MAX_EXPORT_HOPS = 8
_RESOLVE_EXTS = (
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".d.ts",
    ".d.mts",
    ".d.cts",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
)
_JS_TO_TS_EXTS = {
    ".js": (".ts", ".tsx", ".d.ts", ".js"),
    ".jsx": (".tsx", ".ts", ".d.ts", ".jsx"),
    ".mjs": (".mts", ".d.mts", ".mjs"),
    ".cjs": (".cts", ".d.cts", ".cjs"),
}
_VALUE_DECL_TYPES = frozenset(
    {
        "function_declaration",
        "function_signature",
        "generator_function_declaration",
        "class_declaration",
        "abstract_class_declaration",
        "enum_declaration",
        "internal_module",
        "module",
    }
)
_TYPE_ONLY_DECL_TYPES = frozenset({"type_alias_declaration", "interface_declaration"})


@dataclass(frozen=True)
class _ModuleExportSummary:
    local_values: frozenset[str]
    local_types: frozenset[str]
    value_imports: dict[str, tuple[tuple[str, str], ...]]
    direct_value_exports: frozenset[str]
    direct_type_exports: frozenset[str]
    local_reexports: dict[str, tuple[str, ...]]
    from_reexports: dict[str, tuple[tuple[str, str], ...]]
    star_reexports: tuple[str, ...]


class _ExportCollector:
    """Collect module-level declarations, imports, and exports from one AST."""

    def __init__(self, source: bytes) -> None:
        self.source = source
        self.local_values: set[str] = set()
        self.local_types: set[str] = set()
        self.value_imports: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self.direct_value_exports: set[str] = set()
        self.direct_type_exports: set[str] = set()
        self.local_reexports: dict[str, list[str]] = defaultdict(list)
        self.from_reexports: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self.star_reexports: list[str] = []

    def _collect_binding_names(self, pattern, names: set[str]) -> None:
        pending = [pattern]
        while pending:
            node = pending.pop()
            if node is None:
                continue
            if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
                names.add(node_text(self.source, node))
            elif node.type == "pair_pattern":
                pending.append(node.child_by_field_name("value"))
            elif node.type in {"assignment_pattern", "object_assignment_pattern"}:
                pending.append(node.child_by_field_name("left"))
            elif node.type in {"object_pattern", "array_pattern", "rest_pattern"}:
                pending.extend(node.named_children)

    def _decl_value_names(self, decl, names: set[str]) -> None:
        if decl.type in {"lexical_declaration", "variable_declaration"}:
            for child in decl.named_children:
                if child.type == "variable_declarator":
                    self._collect_binding_names(child.child_by_field_name("name"), names)
        elif decl.type in _VALUE_DECL_TYPES:
            name_node = decl.child_by_field_name("name")
            if name_node is not None:
                names.add(node_text(self.source, name_node))

    def _record_decl(self, decl, *, exported: bool) -> None:
        if decl.type == "ambient_declaration":
            for child in decl.named_children:
                self._record_decl(child, exported=exported)
            return
        if decl.type in _TYPE_ONLY_DECL_TYPES:
            name_node = decl.child_by_field_name("name")
            if name_node is not None:
                name = node_text(self.source, name_node)
                self.local_types.add(name)
                if exported:
                    self.direct_type_exports.add(name)
            return
        found: set[str] = set()
        self._decl_value_names(decl, found)
        self.local_values.update(found)
        if exported:
            self.direct_value_exports.update(found)

    def _record_import_binding(self, binding, spec: str | None, stmt_type_only: bool) -> None:
        if stmt_type_only or binding.type_only:
            self.local_types.add(binding.local)
        elif binding.kind == "namespace" or binding.imported == NAMESPACE_IMPORT:
            self.local_values.add(binding.local)
        elif spec:
            self.value_imports[binding.local].append((spec, binding.imported))
        else:
            self.local_values.add(binding.local)

    def _record_import(self, stmt) -> None:
        stmt_type_only = is_type_only(stmt)
        spec = string_literal_value(self.source, stmt.child_by_field_name("source"))
        for clause in stmt.named_children:
            if clause.type == "import_clause":
                for binding in iter_import_clause_bindings(self.source, clause):
                    self._record_import_binding(binding, spec, stmt_type_only)
            elif clause.type == "import_require_clause":
                ident = next((c for c in clause.named_children if c.type == "identifier"), None)
                if ident is not None:
                    self.local_values.add(node_text(self.source, ident))

    def _spec_name(self, node) -> str:
        if node is None:
            return ""
        if node.type == "string":
            return string_literal_value(self.source, node) or ""
        return node_text(self.source, node)

    def _record_export_clause(self, clause, *, stmt_type_only: bool, spec: str | None) -> None:
        for item in clause.named_children:
            if item.type != "export_specifier":
                continue
            local_name = self._spec_name(item.child_by_field_name("name"))
            exported_name = self._spec_name(
                item.child_by_field_name("alias") or item.child_by_field_name("name")
            )
            if not exported_name:
                continue
            if stmt_type_only or is_type_only(item):
                self.direct_type_exports.add(exported_name)
            elif spec is not None:
                self.from_reexports[exported_name].append((spec, local_name))
            elif local_name:
                self.local_reexports[exported_name].append(local_name)

    def _is_type_only_export(self, stmt) -> bool:
        if is_type_only(stmt):
            return True
        if (
            len(stmt.children) >= 2
            and stmt.children[0].type == "export"
            and stmt.children[1].type in {"*", "namespace_export"}
        ):
            gap = self.source[stmt.children[0].end_byte : stmt.children[1].start_byte].strip()
            return gap == b"type"
        return False

    def _record_default_export(self, stmt) -> None:
        val = stmt.child_by_field_name("value") or stmt.child_by_field_name("declaration")
        if val is None:
            self.direct_value_exports.add("default")
            return
        if val.type in _TYPE_ONLY_DECL_TYPES:
            self.direct_type_exports.add("default")
            self._record_decl(val, exported=False)
            return
        if val.type == "identifier":
            self.local_reexports["default"].append(node_text(self.source, val))
            return
        self.direct_value_exports.add("default")
        self._record_decl(val, exported=False)

    def _record_export_clause_or_ns(
        self, stmt, *, stmt_type_only: bool, spec: str | None
    ) -> bool:
        for child in stmt.named_children:
            if child.type == "export_clause":
                self._record_export_clause(child, stmt_type_only=stmt_type_only, spec=spec)
                return True
            if child.type == "namespace_export":
                ident = next((c for c in child.named_children if c.type == "identifier"), None)
                if ident is not None:
                    target = self.direct_type_exports if stmt_type_only else self.direct_value_exports
                    target.add(node_text(self.source, ident))
                return True
        return False

    def _record_export(self, stmt) -> None:
        stmt_type_only = self._is_type_only_export(stmt)
        if any(child.type == "default" for child in stmt.children):
            self._record_default_export(stmt)
            return
        decl = stmt.child_by_field_name("declaration")
        if decl is not None:
            self._record_decl(decl, exported=True)
            return
        spec = string_literal_value(self.source, stmt.child_by_field_name("source"))
        if self._record_export_clause_or_ns(stmt, stmt_type_only=stmt_type_only, spec=spec):
            return
        if not stmt_type_only and spec and any(child.type == "*" for child in stmt.children):
            self.star_reexports.append(spec)

    def _record_cjs_object_keys(self, obj_node) -> None:
        if obj_node is None or obj_node.type != "object":
            return
        for child in obj_node.named_children:
            if child.type == "shorthand_property_identifier":
                self.direct_value_exports.add(node_text(self.source, child))
            elif child.type == "pair":
                key = child.child_by_field_name("key")
                if key is not None:
                    self.direct_value_exports.add(node_text(self.source, key).strip("'\""))

    def _record_cjs_prop_export(self, left_text: str) -> None:
        for prefix in ("exports.", "module.exports."):
            if left_text.startswith(prefix):
                prop = left_text[len(prefix) :]
                if prop and "." not in prop:
                    self.direct_value_exports.add(prop)
                return

    def _record_cjs_exports(self, stmt) -> None:
        expr = stmt.named_children[0] if stmt.named_children else None
        if expr is None or expr.type != "assignment_expression":
            return
        left = expr.child_by_field_name("left")
        if left is None or left.type != "member_expression":
            return
        left_text = node_text(self.source, left).replace(" ", "")
        if left_text == "module.exports":
            self._record_cjs_object_keys(expr.child_by_field_name("right"))
            return
        self._record_cjs_prop_export(left_text)

    def collect(self, root) -> _ModuleExportSummary:
        for stmt in root.named_children:
            stype = stmt.type
            if stype == "import_statement":
                self._record_import(stmt)
            elif stype == "import_alias":
                name_node = stmt.child_by_field_name("name")
                if name_node is not None:
                    self.local_values.add(node_text(self.source, name_node))
            elif stype == "export_statement":
                self._record_export(stmt)
            elif stype == "expression_statement":
                self._record_cjs_exports(stmt)
            else:
                self._record_decl(stmt, exported=False)
        return _ModuleExportSummary(
            local_values=frozenset(self.local_values),
            local_types=frozenset(self.local_types),
            value_imports={k: tuple(v) for k, v in self.value_imports.items()},
            direct_value_exports=frozenset(self.direct_value_exports),
            direct_type_exports=frozenset(self.direct_type_exports),
            local_reexports={k: tuple(v) for k, v in self.local_reexports.items()},
            from_reexports={k: tuple(v) for k, v in self.from_reexports.items()},
            star_reexports=tuple(self.star_reexports),
        )


def _file_stamp(path: str) -> tuple[int, ...] | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@lru_cache(maxsize=4096)
def _cached_module_summary(
    path: str, _stamp: tuple[int, ...]
) -> _ModuleExportSummary | None:
    from .analysis import _load_entry_config_ast

    source, root = _load_entry_config_ast(path)
    if source is None or root is None:
        return None
    return _ExportCollector(source).collect(root)


def _module_summary(path: str) -> _ModuleExportSummary | None:
    stamp = _file_stamp(path)
    if stamp is None:
        return None
    return _cached_module_summary(path, stamp)


def _relative_candidates(target: str) -> list[str]:
    stem, ext = os.path.splitext(target)
    ext_low = ext.lower()
    if ext_low in _JS_TO_TS_EXTS:
        return [stem + suffix for suffix in _JS_TO_TS_EXTS[ext_low]]
    candidates = [target]
    candidates.extend(target + suffix for suffix in _RESOLVE_EXTS)
    if os.path.isdir(target):
        candidates.extend(os.path.join(target, "index" + suffix) for suffix in _RESOLVE_EXTS)
    return candidates


def _resolve_target_file(spec: str, importer: str) -> str | None:
    if not spec:
        return None
    if spec.startswith("."):
        target = os.path.normpath(os.path.join(os.path.dirname(importer), spec))
        for cand in _relative_candidates(target):
            if os.path.isfile(cand):
                return os.path.realpath(cand)
        return None
    roots = _enclosing_package_roots(importer)
    if not roots:
        return None
    from .resolve import MonorepoResolver

    resolved = MonorepoResolver(roots[-1]).resolve(spec, importer)
    if resolved and os.path.isfile(resolved):
        return os.path.realpath(resolved)
    return None


def _is_local_binding_type_only(
    file_path: str,
    summary: _ModuleExportSummary,
    local_name: str,
    depth: int,
    visited: frozenset[tuple[str, str]],
) -> bool:
    if local_name in summary.local_values:
        return False
    imports = summary.value_imports.get(local_name)
    if imports:
        return all(
            _is_imported_symbol_type_only(file_path, spec, imp, depth, visited)
            for spec, imp in imports
        )
    return local_name in summary.local_types


def _star_reexports_status(
    file_path: str,
    summary: _ModuleExportSummary,
    sym_name: str,
    depth: int,
    visited: frozenset[tuple[str, str]],
) -> tuple[bool, bool]:
    """Return ``(has_possible_value, has_type)`` from ``export *`` targets."""
    if sym_name == "default" or not summary.star_reexports:
        return False, False
    saw_type = False
    for spec in summary.star_reexports:
        target = _resolve_target_file(spec, file_path)
        if target is None:
            return True, False
        status = _symbol_export_status(target, sym_name, depth + 1, visited)
        if status == "value":
            return True, False
        if status == "type":
            saw_type = True
    return False, saw_type


def _has_value_reexport(
    file_path: str,
    summary: _ModuleExportSummary,
    sym_name: str,
    depth: int,
    next_visited: frozenset[tuple[str, str]],
) -> bool:
    for local_name in summary.local_reexports.get(sym_name, ()):
        if not _is_local_binding_type_only(file_path, summary, local_name, depth, next_visited):
            return True
    for spec, imp in summary.from_reexports.get(sym_name, ()):
        if not _is_imported_symbol_type_only(file_path, spec, imp, depth, next_visited):
            return True
    return False


def _has_type_export_record(
    summary: _ModuleExportSummary, sym_name: str, star_type: bool
) -> bool:
    return (
        star_type
        or sym_name in summary.direct_type_exports
        or sym_name in summary.local_reexports
        or sym_name in summary.from_reexports
    )


def _symbol_export_status(
    file_path: str,
    sym_name: str,
    depth: int,
    visited: frozenset[tuple[str, str]],
) -> str:
    """Return ``'value'``, ``'type'``, or ``'absent'`` for ``sym_name`` in ``file_path``."""
    key = (file_path, sym_name)
    if depth >= _MAX_EXPORT_HOPS or key in visited:
        return "value"
    summary = _module_summary(file_path)
    if summary is None or sym_name in summary.direct_value_exports:
        return "value"
    next_visited = visited | {key}
    if _has_value_reexport(file_path, summary, sym_name, depth, next_visited):
        return "value"
    star_val, star_type = _star_reexports_status(
        file_path, summary, sym_name, depth, next_visited
    )
    if star_val:
        return "value"
    return "type" if _has_type_export_record(summary, sym_name, star_type) else "absent"


def _is_imported_symbol_type_only(
    importer_path: str,
    spec: str,
    imported_name: str,
    depth: int,
    visited: frozenset[tuple[str, str]],
) -> bool:
    target = _resolve_target_file(spec, importer_path)
    if target is None:
        return False
    return _symbol_export_status(target, imported_name, depth + 1, visited) == "type"


def _collect_reexported_values(
    file_path: str, summary: _ModuleExportSummary, depth: int
) -> set[str]:
    names: set[str] = set()
    empty_sym: frozenset[tuple[str, str]] = frozenset()
    for exported_name, locals_ in summary.local_reexports.items():
        if any(
            not _is_local_binding_type_only(file_path, summary, loc, depth, empty_sym)
            for loc in locals_
        ):
            names.add(exported_name)
    for exported_name, refs in summary.from_reexports.items():
        if any(
            not _is_imported_symbol_type_only(file_path, spec, imp, depth, empty_sym)
            for spec, imp in refs
        ):
            names.add(exported_name)
    return names


def _collect_exported_values(
    file_path: str, depth: int, visited: frozenset[str]
) -> frozenset[str] | None:
    if depth >= _MAX_EXPORT_HOPS or file_path in visited:
        return None
    summary = _module_summary(file_path)
    if summary is None:
        return frozenset()
    names = set(summary.direct_value_exports)
    names |= _collect_reexported_values(file_path, summary, depth)
    next_visited = visited | {file_path}
    for spec in summary.star_reexports:
        target = _resolve_target_file(spec, file_path)
        if target is None:
            return None
        sub = _collect_exported_values(target, depth + 1, next_visited)
        if sub is None:
            return None
        names.update(sub - {"default"})
    return frozenset(names)


def exported_value_names_for_file(path: str) -> frozenset[str] | None:
    """Runtime value export names for ``path``, or ``None`` if unknown (e.g. external ``export *``)."""
    real_path = os.path.realpath(path)
    return _collect_exported_values(real_path, 0, frozenset())


def clear_value_export_caches() -> None:
    _cached_module_summary.cache_clear()
