"""Shared syntax and import helpers for static registration evidence."""

from __future__ import annotations

import ast
from pathlib import Path

from skylos.deadcode._reachability_bindings import default_expressions, namespace_name

_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)


def _resolved(path: Path | str, cache: dict[str, str]) -> str:
    raw = str(path)
    key = cache.get(raw)
    if key is None:
        try:
            key = str(Path(raw).resolve())
        except OSError:
            key = raw
        cache[raw] = key
    return key


def _child_stmt_blocks(stmt: ast.AST) -> list[list[ast.stmt]]:
    blocks: list[list[ast.stmt]] = []
    for attr in ("finalbody", "orelse", "body"):
        sub = getattr(stmt, attr, None)
        if sub:
            blocks.append(sub)
    for container_attr in ("handlers", "cases"):
        items = getattr(stmt, container_attr, None)
        if items:
            blocks.extend(item.body for item in reversed(items) if item.body)
    return blocks


def _iter_all_statements(tree: ast.AST):
    stack = list(reversed(getattr(tree, "body", ())))
    while stack:
        stmt = stack.pop()
        yield stmt
        for block in _child_stmt_blocks(stmt):
            stack.extend(reversed(block))


def _iter_own_statements(body: list[ast.stmt]):
    stack: list[ast.stmt] = list(reversed(body))
    while stack:
        stmt = stack.pop()
        yield stmt
        if isinstance(stmt, (*_FUNCTION_NODES, ast.ClassDef)):
            continue
        for block in _child_stmt_blocks(stmt):
            stack.extend(reversed(block))


def _first_param(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    params = [*node.args.posonlyargs, *node.args.args]
    if params:
        return params[0].arg
    return None


_LEAF_AST_NODES = (
    ast.Name,
    ast.Constant,
    ast.Load,
    ast.Store,
    ast.Del,
    ast.Pass,
    ast.Break,
    ast.Continue,
    ast.operator,
    ast.unaryop,
    ast.cmpop,
    ast.boolop,
)


def _non_leaf_children(node: ast.AST) -> list[ast.AST]:
    children: list[ast.AST] = []
    for field_name in node._fields:
        value = getattr(node, field_name, None)
        if isinstance(value, list):
            children.extend(
                item
                for item in value
                if isinstance(item, ast.AST) and not isinstance(item, _LEAF_AST_NODES)
            )
        elif isinstance(value, ast.AST) and not isinstance(value, _LEAF_AST_NODES):
            children.append(value)
    return children


def _own_body_nodes(node: ast.FunctionDef | ast.AsyncFunctionDef):
    stack = list(reversed(node.body))
    while stack:
        current = stack.pop()
        yield current
        if isinstance(
            current, (*_FUNCTION_NODES, ast.ClassDef, ast.Lambda, *_LEAF_AST_NODES)
        ):
            continue
        children = _non_leaf_children(current)
        if children:
            children.reverse()
            stack.extend(children)


def _module_level_statements(statements):
    """Statements that run at import time, including nested blocks."""
    for statement in statements:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        yield statement
        for name in ("body", "orelse", "finalbody"):
            children = getattr(statement, name, None)
            if isinstance(children, list):
                yield from _module_level_statements(children)
        for handler in getattr(statement, "handlers", None) or ():
            yield from _module_level_statements(handler.body)
        for case in getattr(statement, "cases", None) or ():
            yield from _module_level_statements(case.body)


def _package_base(module: str, path: Path, level: int) -> str | None:
    if module:
        parts = module.split(".")
    else:
        parts = []
    if path.name != "__init__.py":
        parts = parts[:-1]
    if level > 1:
        if level - 1 > len(parts):
            return None
        parts = parts[: len(parts) - (level - 1)]
    return ".".join(parts)


def _import_aliases(
    tree: ast.Module, module: str | None, path: Path
) -> tuple[dict[str, str], dict[str, str]]:
    """Module-level ``from X import N as A`` and ``import X as A`` bindings.

    A name bound both unconditionally and inside ``if TYPE_CHECKING:`` or
    ``try:`` keeps its unconditional meaning.
    """
    names: dict[str, str] = {}
    modules: dict[str, str] = {}
    for stmt in [*reversed([*_module_level_statements(tree.body)]), *tree.body]:
        if isinstance(stmt, ast.ImportFrom):
            source = stmt.module or ""
            if stmt.level:
                if module is None:
                    continue
                base = _package_base(module, path, stmt.level)
                if base is None:
                    continue
                if base and source:
                    source = f"{base}.{source}"
                elif base:
                    source = base
            if not source:
                continue
            for alias in stmt.names:
                if alias.name == "*":
                    continue
                names[alias.asname or alias.name] = f"{source}.{alias.name}"
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.asname:
                    modules[alias.asname] = alias.name
                else:
                    head = alias.name.split(".", 1)[0]
                    modules[head] = head
    return names, modules


def _decorator_reference(
    decorator: ast.AST,
    names: dict[str, str],
    modules: dict[str, str],
    module: str,
    *,
    owner_name: str = "",
) -> tuple[str, str | None]:
    """(leaf name, qualified name if resolvable) for a decorator expression."""
    node = decorator
    while isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        if node.id in names:
            return node.id, names[node.id]
        if module:
            return node.id, f"{module}.{node.id}"
        return node.id, None
    if isinstance(node, ast.Attribute):
        parts = []
        current: ast.AST = node
        while isinstance(current, ast.Attribute):
            parts.append(namespace_name(owner_name, current.attr))
            current = current.value
        if isinstance(current, ast.Name):
            root = modules.get(current.id) or names.get(current.id)
            if root:
                return parts[0], ".".join([root, *reversed(parts)])
        return parts[0], None
    return "", None


def _is_signature_stub(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for decorator in node.decorator_list:
        if isinstance(decorator, ast.Call):
            target = decorator.func
        else:
            target = decorator
        if isinstance(target, ast.Attribute):
            name = target.attr
        else:
            name = getattr(target, "id", "")
        if name == "overload":
            return True
    for stmt in node.body:
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        return False
    return True


def _is_static(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for decorator in node.decorator_list:
        if isinstance(decorator, ast.Name) and decorator.id == "staticmethod":
            return True
    return False


def _executed_nodes(statements):
    """Potentially executed expressions, without deferred callable bodies."""
    pending = list(reversed(statements))
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, _FUNCTION_NODES):
            children = [*node.decorator_list, *default_expressions(node.args)]
        elif isinstance(node, ast.Lambda):
            children = default_expressions(node.args)
        elif isinstance(node, ast.GeneratorExp):
            children = [node.generators[0].iter]
        elif isinstance(node, ast.If) and isinstance(node.test, ast.Constant):
            children = [node.test]
            if node.test.value:
                children.extend(node.body)
            else:
                children.extend(node.orelse)
        elif (
            isinstance(node, ast.While)
            and isinstance(node.test, ast.Constant)
            and not node.test.value
        ):
            children = [node.test, *node.orelse]
        else:
            children = list(ast.iter_child_nodes(node))
        pending.extend(reversed(children))


def _attribute_root(node: ast.AST) -> str | None:
    if not isinstance(node, ast.Attribute):
        return None
    current: ast.AST = node
    while isinstance(current, ast.Attribute):
        current = current.value
    if isinstance(current, ast.Name):
        return current.id
    return None
