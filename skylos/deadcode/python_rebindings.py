"""Separate discarded module bindings from the final, importable object."""

from __future__ import annotations

import ast
import re
import sys
from itertools import pairwise
from pathlib import Path

from skylos.analysis.ast_cache import MODE_STRICT, load_python_module
from skylos.analysis.python_imports import _initialization_nodes
from skylos.deadcode._reachability_bindings import bound_names
from skylos.deadcode.python_proofs import qualified_name, scope_bindings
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


def _literal_parametrization(stmt, bindings):
    # pytest marks the function for later collection. An unknown decorator
    # or a computed parameter value can instead capture the earlier binding.
    if len(stmt.decorator_list) != 1:
        return False
    call = stmt.decorator_list[0]
    return (
        isinstance(call, ast.Call)
        and len(call.args) == 2
        and not call.keywords
        and qualified_name(call.func, bindings) == "pytest.mark.parametrize"
        and all(
            isinstance(n, (ast.Constant, ast.List, ast.Tuple, ast.Load))
            for arg in call.args
            for n in ast.walk(arg)
        )
    )


def _header_reads(stmt, typing_names, primitives, bindings):
    """Return explicit header reads or None when initialization can call out."""
    if getattr(stmt, "type_params", ()) or (
        stmt.decorator_list and not _literal_parametrization(stmt, bindings)
    ):
        return None
    reads = {
        n.id
        for dec in stmt.decorator_list
        for n in ast.walk(dec)
        if isinstance(n, ast.Name)
    }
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
    imports = (
        scope_bindings(body)
        if any(isinstance(s, _FUNCTIONS) and s.decorator_list for s in body)
        else {}
    )
    if "*" in imports or "pytest" in project_modules:
        imports = {}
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
            reads = _header_reads(stmt, typing_names, primitives, imports)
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
            and not getattr(first, "type_params", ())
        )
    return (
        isinstance(first, _IMPORTS)
        and isinstance(last, _IMPORTS)
        and len(first.names) == 1
        and (first.names[0].asname or first.names[0].name.partition(".")[0])
        == definition.binding_name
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
        and len(d.suppression_lines) >= 2
    ]
    if not candidates:
        return []
    try:
        _, tree = load_python_module(Path(path), MODE_STRICT)
    except (OSError, SyntaxError, ValueError, RecursionError):
        return []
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
        lines = sorted(d.suppression_lines)
        if lines[0] != d.line or positions.get(d.line) is None:
            continue
        if len(lines) == 2 and positions.get(lines[-1]) is None:
            extra = _unread_script_import(
                tree, d, tree.body[positions[d.line]], project_modules
            )
            if extra is not None:
                unused.append(extra)
            continue
        # Multiline imports also record their delimiters for suppressions.
        # Split only whole, unambiguous module statements.
        if any(positions.get(line) is None for line in lines):
            continue
        statements = [tree.body[positions[line]] for line in lines]
        if not all(_matches(d, a, b) for a, b in pairwise(statements)):
            continue
        for first, last in pairwise(lines):
            start, end = positions[first], positions[last]
            stmt = tree.body[start]
            name = d.binding_name if d.type == "import" else d.simple_name
            if reads[start] is None and (d.type == "import" or stmt.decorator_list):
                continue
            if any(row is None or name in row for row in reads[start + 1 : end + 1]):
                continue
            old = Definition(d.name, d.type, d.filename, first, node=stmt)
            old.binding_name = name
            old.python_rebound_at = last
            old.why_unused.append(
                f"Replaced on line {last} before the binding can be read."
            )
            unused.append(old)
            d.suppression_lines.discard(first)
            d.line = lines[-1]
    return unused
