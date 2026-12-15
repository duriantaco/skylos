"""Separate discarded module bindings from the final, importable object."""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

from skylos.analysis.ast_cache import MODE_STRICT, load_python_module
from skylos.analysis.python_imports import _initialization_nodes
from skylos.deadcode._reachability_bindings import bound_names
from skylos.deadcode.web_framework_ast import _main_guard
from skylos.visitors.base import _IMPORT_EFFECT_STDLIB_MODULES, Definition

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_IMPORTS = (ast.ImportFrom, ast.Import)


def _stdlib_import(stmt, project_modules):
    if (
        not isinstance(stmt, _IMPORTS)
        or getattr(stmt, "is_lazy", False)
        or getattr(stmt, "level", 0)
        or len(stmt.names) != 1
        or stmt.lineno != stmt.end_lineno
        or stmt.names[0].name == "*"
    ):
        return False
    module = stmt.module if isinstance(stmt, ast.ImportFrom) else stmt.names[0].name
    root = module.partition(".")[0]
    return (
        root in sys.stdlib_module_names
        and root not in project_modules
        and root != "__future__"
        and root not in _IMPORT_EFFECT_STDLIB_MODULES
    )


def _header_reads(stmt, typing_names, primitives):
    """Return explicit header reads or None when initialization can call out."""
    if stmt.decorator_list or getattr(stmt, "type_params", ()):
        return None
    reads = set()
    for expr in (stmt.args, stmt.returns):
        if expr is None:
            continue
        for node in ast.walk(expr):
            if isinstance(node, ast.Name):
                reads.add(node.id)
            elif isinstance(node, ast.Subscript):
                # User-defined subscriptions may run arbitrary initialization code.
                if (
                    not isinstance(node.value, ast.Name)
                    or node.value.id not in typing_names
                    or not isinstance(node.slice, ast.Name)
                    or node.slice.id not in primitives
                ):
                    return None
            elif not isinstance(
                node,
                (
                    ast.arguments,
                    ast.arg,
                    ast.Load,
                    ast.Constant,
                    ast.Tuple,
                ),
            ):
                return None
    return reads


def _initialization_reads(body, project_modules):
    """Unknown effects invalidate previous bindings and known typing aliases."""
    # Even typing subscriptions can call a user-defined argument's __hash__.
    primitives = {"bool", "bytes", "float", "int", "str"}
    typing_names = set()
    for stmt in body:
        if _stdlib_import(stmt, project_modules):
            alias = stmt.names[0]
            local = alias.asname or alias.name.partition(".")[0]
            primitives.discard(local)
            typing_names.discard(local)
            if isinstance(stmt, ast.ImportFrom) and stmt.module == "typing":
                typing_names.add(local)
            yield set()
        elif isinstance(stmt, _FUNCTIONS):
            reads = _header_reads(stmt, typing_names, primitives)
            yield reads
            if reads is None:
                primitives.clear()
                typing_names.clear()
            primitives.discard(stmt.name)
            typing_names.discard(stmt.name)
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            yield set()
        else:
            primitives.clear()
            typing_names.clear()
            yield None


def _matches(definition, first, last):
    if definition.type == "function":
        return (
            isinstance(first, _FUNCTIONS)
            and isinstance(last, _FUNCTIONS)
            and first.name == last.name == definition.simple_name
            and not first.decorator_list
            and not getattr(first, "type_params", ())
        )
    return (
        isinstance(first, _IMPORTS)
        and isinstance(last, _IMPORTS)
        and ast.dump(first) == ast.dump(last)
    )


def _read_before_guard_only(tree, name, first, last):
    """A lexically earlier lookup may be deferred until the script runs."""
    if bound_names(tree.body).counts[name] != 2:
        return False
    reads = set()
    token = re.compile(rf"\b{re.escape(name)}\b")
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == name:
            if not isinstance(node.ctx, ast.Load) or not first < node.lineno < last:
                return False
            reads.add(node)
        if _ambiguous_import_use(node, token):
            return False
    return bool(reads) and reads.issubset(_initialization_nodes(tree))


def _ambiguous_import_use(node, token):
    if isinstance(node, ast.Name):
        return node.id in {
            "__lazy_modules__",
            "__all__",
            "globals",
            "locals",
            "vars",
            "eval",
            "exec",
        }
    if isinstance(node, ast.alias):
        return node.name == "*"
    if isinstance(node, ast.Attribute):
        return node.attr == "modules"
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(token.search(node.value))
    return False


def _unread_script_import(tree, d, first, project_modules):
    """Match a second plain standard-library import inside the main guard."""
    if (
        d.type != "import"
        or d.in_init
        or d.is_exported
        or not isinstance(first, ast.Import)
        or not _stdlib_import(first, project_modules)
        or first.names[0].asname
        or first.names[0].name != d.name
        or "." in d.name
    ):
        return None
    last = max(d.suppression_lines)
    for guard in tree.body:
        if not isinstance(guard, ast.If) or not _main_guard(guard.test):
            continue
        for node in guard.body:
            if (
                isinstance(node, ast.Import)
                and node.lineno == node.end_lineno == last
                and not getattr(node, "is_lazy", False)
                and any(a.name == d.name and not a.asname for a in node.names)
                and _read_before_guard_only(tree, d.name, d.line, last)
            ):
                extra = Definition(d.name, "import", d.filename, last, node=node)
                extra.why_unused.append(
                    f"All reads precede this import and refer to the import on line {d.line}."
                )
                d.suppression_lines = {d.line}
                return extra
    return None


def split_repeated_bindings(definitions, path, project_modules):
    """Separate overwritten declarations and unread script imports from live sites."""
    if not str(path).endswith(".py"):
        return []
    candidates = [
        d
        for d in definitions
        if d.type in {"import", "function"}
        and not d.import_scope
        and not d.conditional_import
        and len(d.suppression_lines) == 2
    ]
    if not candidates:
        return []
    _, tree = load_python_module(Path(path), MODE_STRICT)
    if tree is None:
        return []
    positions = {}
    reads = list(_initialization_reads(tree.body, project_modules))
    for index, stmt in enumerate(tree.body):
        if stmt.lineno in positions:
            positions[stmt.lineno] = None
        else:
            positions[stmt.lineno] = index

    unused = []
    for d in candidates:
        first, last = sorted(d.suppression_lines)
        start, end = positions.get(first), positions.get(last)
        if start is None or first != d.line:
            continue
        if end is None:
            extra = _unread_script_import(tree, d, tree.body[start], project_modules)
            if extra is not None:
                unused.append(extra)
            continue
        if not _matches(d, tree.body[start], tree.body[end]):
            continue
        name = d.binding_name if d.type == "import" else d.simple_name
        if d.type == "import" and reads[start] is None:
            continue
        if any(row is None or name in row for row in reads[start + 1 : end + 1]):
            continue
        old = Definition(d.name, d.type, d.filename, first, node=tree.body[start])
        old.binding_name = name
        old.python_rebound_at = last
        old.why_unused.append(
            f"Replaced on line {last} before the binding can be read."
        )
        unused.append(old)
        d.line = last
        d.suppression_lines = {last}
    return unused
