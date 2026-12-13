"""Python import sites shared by the file worker and the dependency graph."""

from __future__ import annotations

import ast
from pathlib import Path

from skylos.deadcode.web_framework_ast import _main_guard
from skylos.rules.quality._protocols import type_checking_guard_branches

FROM_IMPORT_KINDS = frozenset({"from_import", "lazy_from_import"})
_LAZY_MODULES = "__lazy_modules__"


def absolute_from_module(
    node: ast.ImportFrom, module_name: str, file_path: str | Path
) -> str | None:
    if node.level == 0:
        return node.module
    package = module_name
    if Path(file_path).name != "__init__.py" and "." in module_name:
        package = module_name.rsplit(".", 1)[0]
    parts = package.split(".") if package else []
    up = node.level - 1
    if up > len(parts):
        return None
    base = ".".join(parts[: len(parts) - up])
    return f"{base}.{node.module}" if node.module and base else node.module or base


def _literal_modules(value: ast.expr | None) -> frozenset[str]:
    if not isinstance(value, (ast.List, ast.Set, ast.Tuple)):
        return frozenset()
    if not all(
        isinstance(e, ast.Constant) and isinstance(e.value, str) for e in value.elts
    ):
        return frozenset()
    return frozenset(e.value for e in value.elts)


def _is_setting(node: ast.AST) -> bool:
    return isinstance(node, ast.Name) and node.id == _LAZY_MODULES


def _initialization_children(node: ast.AST):
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        yield from getattr(node, "decorator_list", ())
        yield from node.args.defaults
        yield from (default for default in node.args.kw_defaults if default is not None)
    elif isinstance(node, ast.AnnAssign):
        yield node.target
        if node.value is not None:
            yield node.value
    elif isinstance(node, ast.GeneratorExp):
        yield node.generators[0].iter
    elif not isinstance(node, getattr(ast, "TypeAlias", ())):
        yield from ast.iter_child_nodes(node)


def _initialization_nodes(tree: ast.AST):
    guards = type_checking_guard_branches(tree) if isinstance(tree, ast.Module) else {}
    stack = [tree]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, ast.If) and _main_guard(node.test):
            stack.extend(node.orelse)
        elif id(node) in guards:
            stack.extend(node.orelse if guards[id(node)] else node.body)
        else:
            stack.extend(_initialization_children(node))


def _changes_setting(node: ast.AST) -> bool:
    if isinstance(node, ast.alias):
        return (node.asname or node.name.split(".", 1)[0]) == _LAZY_MODULES
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == _LAZY_MODULES
    if isinstance(node, ast.Attribute):
        return _is_setting(node.value)
    if isinstance(node, ast.Subscript) and _is_setting(node.value):
        return not isinstance(node.ctx, ast.Load)
    return _is_setting(node) and not isinstance(node.ctx, ast.Load)


def _settings_after(stmt: ast.AST, modules: frozenset[str]) -> frozenset[str]:
    if isinstance(stmt, ast.Assign) and any(map(_is_setting, stmt.targets)):
        return _literal_modules(stmt.value)
    if isinstance(stmt, ast.AnnAssign) and _is_setting(stmt.target):
        return modules if stmt.value is None else _literal_modules(stmt.value)
    if modules and any(map(_changes_setting, _initialization_nodes(stmt))):
        return frozenset()
    return modules


def lazy_module_settings(tree: ast.AST) -> dict[ast.AST, frozenset[str]]:
    """Snapshot literal PEP 810 settings at each top-level import, in source order."""
    settings = {}
    modules = frozenset()
    for stmt in ast.iter_child_nodes(tree):
        if modules and isinstance(stmt, (ast.Import, ast.ImportFrom)):
            settings[stmt] = modules
        modules = _settings_after(stmt, modules)
    return settings


def is_lazy_import(
    node: ast.AST, module: str, settings: dict[ast.AST, frozenset[str]]
) -> bool:
    return bool(getattr(node, "is_lazy", False)) or module in settings.get(node, ())


def _read_name(node: ast.AST) -> str | None:
    if not isinstance(node, (ast.Name, ast.Attribute)) or not isinstance(
        node.ctx, ast.Load
    ):
        return None
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id, *reversed(parts)])
    return None


def _initialization_reads(tree: ast.AST) -> dict[str, tuple[int, int]]:
    """Last direct read per name outside deferred function bodies and annotations."""
    reads = {}
    for node in _initialization_nodes(tree):
        name = _read_name(node)
        if name:
            position = node.lineno, node.col_offset
            reads[name] = max(position, reads.get(name, position))
    return reads


class PythonImports:
    """Keep all dependencies, marking bindings that can wait until after import."""

    def __init__(self, tree: ast.AST, file: str | Path, module: str):
        self._tree = tree
        self._file = file
        self._module = module
        self._settings = lazy_module_settings(tree)
        self._reads = None

    def _deferred(self, node, module: str, alias: ast.alias) -> bool:
        if not is_lazy_import(node, module, self._settings):
            return False
        if self._reads is None:
            self._reads = _initialization_reads(self._tree)
        binding = alias.asname or alias.name
        return self._reads.get(binding, (0, 0)) < (node.lineno, node.col_offset)

    def _from_records(self, node: ast.ImportFrom, module: str):
        eager = []
        deferred = []
        for alias in node.names:
            if alias.name == "*":
                yield module, node.lineno, "from_import", []
                return
            names = deferred if self._deferred(node, module, alias) else eager
            names.append(alias.name)
        if eager:
            yield module, node.lineno, "from_import", eager
        if deferred:
            yield module, node.lineno, "lazy_from_import", deferred

    def records(self, node: ast.AST):
        if isinstance(node, ast.Import):
            for alias in node.names:
                lazy = self._deferred(node, alias.name, alias)
                kind = "lazy_import" if lazy else "import"
                yield alias.name, node.lineno, kind, [alias.asname or alias.name]
        elif isinstance(node, ast.ImportFrom):
            module = absolute_from_module(node, self._module, self._file)
            if module:
                yield from self._from_records(node, module)
