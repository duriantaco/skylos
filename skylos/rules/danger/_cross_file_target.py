"""Cross-file Python callee and import resolution for interprocedural sinks."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from skylos.analysis.ast_cache import run_memo

from ._literal_tables import LiteralTables
from .cfg_taint import _dotted_name as dotted_name
from .danger_fs.prefix_separator import scope_bindings
from .module_namespace import attribute_write_names, module_name_for, module_rebinding
from .receiver_classes import receiver_classes


@dataclass(frozen=True)
class ResolvedTarget:
    path: Path
    tree: ast.Module
    func: ast.FunctionDef | ast.AsyncFunctionDef
    class_name: str | None
    display: str


@dataclass(frozen=True)
class CallScope:
    path: Path
    func: ast.FunctionDef | ast.AsyncFunctionDef
    imports: dict
    tables: LiteralTables


def _add_import_stmt(stmt: ast.stmt, out: dict) -> None:
    if isinstance(stmt, ast.Import):
        for alias in stmt.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            mod = alias.name if alias.asname else local
            out[local] = (0, mod, None)
    elif isinstance(stmt, ast.ImportFrom):
        for alias in stmt.names:
            if alias.name != "*":
                out[alias.asname or alias.name] = (stmt.level, stmt.module, alias.name)


def module_import_map(
    tree: ast.Module, path: Path
) -> dict[str, tuple[int, str | None, str | None]]:
    """Map local import bindings -> ``(level, module, imported_symbol)``."""
    return run_memo(
        ("cross-file import bindings", tree, path), lambda: _module_imports(tree, path)
    )


def _module_imports(tree, path):
    out: dict[str, tuple[int, str | None, str | None]] = {}
    for stmt in tree.body:
        _add_import_stmt(stmt, out)
    if not out:
        return out
    bindings = _module_bindings(tree)
    unknown, rebound = module_rebinding(tree, module_name_for(path))
    if unknown:
        return {}
    return {
        name: spec
        for name, spec in out.items()
        if name not in rebound and len(bindings.get(name, ())) == 1
    }


def imports_in_scope(imports: dict, func, tables) -> dict:
    """Use the module import only when the active lexical scopes leave it intact."""
    shadowed = set()
    scope = func
    while isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        if scope not in tables.bindings:
            tables._index_scope(scope)
        shadowed.update(tables.bindings[scope])
        scope = tables._enclosing_function(scope)
    return {name: spec for name, spec in imports.items() if name not in shadowed}


def _relative_candidate_name(
    cur_name: str, is_pkg: bool, level: int, mod_name: str | None
) -> str | None:
    pkg = cur_name if is_pkg else cur_name.rpartition(".")[0]
    parts = [p for p in pkg.split(".") if p]
    if level > len(parts):
        return None
    base = parts[: len(parts) - (level - 1)]
    target_parts = [*base, *mod_name.split(".")] if mod_name else base
    return ".".join(target_parts) if target_parts else None


def _resolve_module_path(
    ctx, source_path: Path, level: int, mod_name: str | None
) -> Path | None:
    if level == 0:
        matches = ctx.modules.get(mod_name, ()) if mod_name else ()
        return next(iter(matches)) if len(matches) == 1 else None
    is_pkg = bool(ctx.paths.get(source_path, False))
    candidates: set[Path] = set()
    for cur_name in ctx.names.get(source_path, ()):
        cand = _relative_candidate_name(cur_name, is_pkg, level, mod_name)
        matches = ctx.modules.get(cand, ()) if cand else ()
        if len(matches) > 1:
            return None
        candidates.update(matches)
    return next(iter(candidates)) if len(candidates) == 1 else None


def _unique_top_func(tree: ast.Module, name: str):
    hits = [
        s
        for s in tree.body
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name == name
    ]
    return hits[0] if len(hits) == 1 else None


def _unique_class(tree: ast.Module, name: str) -> ast.ClassDef | None:
    hits = [s for s in tree.body if isinstance(s, ast.ClassDef) and s.name == name]
    return hits[0] if len(hits) == 1 else None


def _unique_method(cls: ast.ClassDef, name: str):
    hits = [
        s
        for s in cls.body
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name == name
    ]
    return hits[0] if len(hits) == 1 else None


def _module_bindings(tree):
    return run_memo(
        ("cross-file definition bindings", tree), lambda: scope_bindings(tree)
    )


def _defined_symbol(tree, path, name):
    declaration = _unique_top_func(tree, name) or _unique_class(tree, name)
    if declaration is None:
        return None
    if len(_module_bindings(tree).get(name, ())) != 1:
        return None
    dynamic, rebound = module_rebinding(tree, module_name_for(path))
    return declaration if not dynamic and name not in rebound else None


def _resolve_symbol_in_file(
    ctx, path: Path, symbol: str, depth: int = 0
) -> tuple[Path, ast.Module, ast.AST] | None:
    tree = ctx.trees.get(path) if depth <= 2 else None
    if not isinstance(tree, ast.Module):
        return None
    found = _defined_symbol(tree, path, symbol)
    if found is not None:
        return path, tree, found
    spec = module_import_map(tree, path).get(symbol)
    if spec is None or spec[2] is None:
        return None
    next_path = _resolve_module_path(ctx, path, spec[0], spec[1])
    if next_path is None or next_path == path:
        return None
    return _resolve_symbol_in_file(ctx, next_path, spec[2], depth + 1)


def _resolve_attr_import(
    ctx, mod: str, parts: list[str]
) -> tuple[Path, ast.Module, ast.AST] | None:
    module_name = ".".join([mod, *parts[1:-1]])
    target_path = _resolve_module_path(ctx, Path(), 0, module_name)
    return _resolve_symbol_in_file(ctx, target_path, parts[-1]) if target_path else None


def resolve_imported_symbol(
    ctx, source_path: Path, imports: dict, name: str
) -> tuple[Path, ast.Module, ast.AST] | None:
    parts = name.split(".")
    spec = imports.get(parts[0])
    if spec is None:
        return None
    level, mod, sym = spec
    if sym is not None:
        if len(parts) != 1:
            return None
        target_path = _resolve_module_path(ctx, source_path, level, mod)
        return _resolve_symbol_in_file(ctx, target_path, sym) if target_path else None
    if len(parts) < 2 or not mod:
        return None
    return _resolve_attr_import(ctx, mod, parts)


def _receiver_class_expr(receiver, func, tables):
    if isinstance(receiver, ast.Name):
        binding = tables.bound_value(receiver, func, module=False)
        receiver = binding[1] if binding else None
    return dotted_name(receiver.func) if isinstance(receiver, ast.Call) else None


def _declared_method(cls, name, caller_tree):
    method = _unique_method(cls, name)
    if method is None or method.decorator_list or cls.decorator_list:
        return None
    writes, computed = attribute_write_names(caller_tree)
    if computed or name in writes:
        return None
    return method if len(_module_bindings(cls).get(name, ())) == 1 else None


def _imported_instance_class(ctx, scope, receiver):
    """``from .services import client``: the class ``client`` was made from in
    the module that defines it."""
    spec = (
        scope.imports.get(receiver.id) if isinstance(receiver, ast.Name) else None
    )
    if spec is None or spec[2] is None:
        return None
    path = _resolve_module_path(ctx, scope.path, spec[0], spec[1])
    tree = ctx.trees.get(path) if path else None
    if not isinstance(tree, ast.Module):
        return None
    name = receiver_classes(tree).name_for(None, ast.Name(spec[2], ast.Load()))
    return _resolve_symbol_in_file(ctx, path, name) if name else None


def _receiver_class(ctx, scope, receiver):
    """``(path, tree, class)`` of the object a method is called on."""
    tree = scope.tables.tree
    classes = receiver_classes(tree)
    owner = classes.owner_of(scope.func, receiver)
    if owner is not None:
        return scope.path, tree, owner
    name = _receiver_class_expr(
        receiver, scope.func, scope.tables
    ) or classes.name_for(scope.func, receiver)
    if name is None:
        return _imported_instance_class(ctx, scope, receiver)
    return resolve_imported_symbol(ctx, scope.path, scope.imports, name)


def _inherited_method(ctx, symbol, name, caller_tree, seen):
    """``(path, tree, class, method)`` for ``name``, in the class or the first
    base of the project that has it."""
    if symbol is None or not isinstance(symbol[2], ast.ClassDef) or symbol[2] in seen:
        return None
    path, tree, cls = symbol
    seen.add(cls)
    if name in _module_bindings(cls):
        method = _declared_method(cls, name, caller_tree)
        return (path, tree, cls, method) if method is not None else None
    for base in cls.bases:
        base_name = dotted_name(base)
        if base_name is None:
            return None
        found = _inherited_method(
            ctx,
            _resolve_symbol_in_file(ctx, path, base_name)
            or resolve_imported_symbol(
                ctx, path, module_import_map(tree, path), base_name
            ),
            name,
            caller_tree,
            seen,
        )
        if found is not None:
            return found
    return None


def _resolve_method_target(ctx, scope, call) -> ResolvedTarget | None:
    if not isinstance(call.func, ast.Attribute):
        return None
    found = _inherited_method(
        ctx,
        _receiver_class(ctx, scope, call.func.value),
        call.func.attr,
        scope.tables.tree,
        set(),
    )
    if found is None or found[0] == scope.path:
        return None
    path, tree, cls, method = found
    return ResolvedTarget(
        path, tree, method, cls.name, f"{path.name}:{cls.name}.{method.name}"
    )


def resolve_call_target(ctx, scope: CallScope, call: ast.Call) -> ResolvedTarget | None:
    qn = dotted_name(call.func)
    symbol = resolve_imported_symbol(ctx, scope.path, scope.imports, qn) if qn else None
    if symbol is not None and isinstance(
        symbol[2], (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        path, tree, function = symbol
        if path == scope.path or function.decorator_list:
            return None
        return ResolvedTarget(
            path, tree, function, None, f"{path.name}:{function.name}"
        )
    return _resolve_method_target(ctx, scope, call)
