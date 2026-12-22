"""Reads of a module's own namespace that select members at run time."""

from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from skylos.deadcode._reachability_bindings import (
    MODULE_BINDING,
    QUALIFIED_BINDING,
    glob_literal,
)

if TYPE_CHECKING:
    from skylos.deadcode._reachability_visitor import SourceVisitor

ANY_NAME = ("*",)
_WHOLE_NAMESPACE_READS = {"copy", "items", "values"}
_FIRE_ENTRYPOINTS = {"fire.Fire", "fire.core.Fire"}


def selected_names(visitor: SourceVisitor, node: ast.AST) -> tuple[str, ...]:
    """Patterns of the module members that ``node`` can select at run time.

    A literal key names one member, which counts as an ordinary reference.
    """
    if isinstance(node, ast.Subscript):
        if isinstance(node.ctx, ast.Load) and _own_namespace(visitor, node.value):
            return _computed_patterns(visitor, node, node.slice)
        return ()
    if isinstance(node, ast.Assign):
        stored = _own_namespace(visitor, node.value)
        return ANY_NAME if stored and not _tracked(visitor, node) else ()
    if not isinstance(node, ast.Call):
        return ()
    if isinstance(node.func, ast.Attribute) and _own_namespace(
        visitor, node.func.value
    ):
        if node.func.attr in _WHOLE_NAMESPACE_READS and not node.args:
            return ANY_NAME
        if node.func.attr == "get" and node.args:
            return _computed_patterns(visitor, node, node.args[0])
        return ()
    callee = _outside_name(visitor, node.func)
    if callee == "inspect.getmembers" and node.args:
        return ANY_NAME if _own_module(visitor, node.args[0]) else ()
    if callee in _FIRE_ENTRYPOINTS and not _names_component(node):
        # Without a component, Fire exposes everything in the calling module.
        return ANY_NAME
    return ()


def _tracked(visitor: SourceVisitor, node: ast.Assign) -> bool:
    """Later reads through every assigned name resolve back to this value."""
    return all(
        visitor._attribute_expression(target) is node.value for target in node.targets
    )


def _computed_patterns(
    visitor: SourceVisitor, lookup: ast.AST, key: ast.AST
) -> tuple[str, ...]:
    key = visitor._attribute_expression(key)
    if isinstance(key, ast.Constant):
        return ()
    texts = visitor.index.caller_names().passed_to(lookup, key)
    if texts is not None:
        return tuple(glob_literal(text) for text in sorted(texts))
    return (visitor._attribute_pattern(key),)


def _names_component(call: ast.Call) -> bool:
    return bool(call.args) or any(
        keyword.arg in {None, "component"} for keyword in call.keywords
    )


def _own_module(visitor: SourceVisitor, node: ast.AST) -> bool:
    binding = visitor._current_module_receiver(visitor._attribute_expression(node))
    return binding is not None and binding[1] in visitor.module.names


def _own_namespace(visitor: SourceVisitor, node: ast.AST) -> bool:
    node = visitor._attribute_expression(node)
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return _own_module(visitor, node.value)
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
        return False
    name = node.func.id
    if name in visitor.local or name in visitor.module.bindings or node.keywords:
        return False
    if name == "globals":
        return not node.args
    if name in {"locals", "vars"} and not node.args:
        return visitor.owner is None
    return name == "vars" and len(node.args) == 1 and _own_module(visitor, node.args[0])


def _outside_name(visitor: SourceVisitor, node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    _bound, binding = visitor._scope_binding(node.id)
    if binding is None or binding[0] not in {MODULE_BINDING, QUALIFIED_BINDING}:
        return None
    return ".".join([binding[1], *reversed(parts)])
