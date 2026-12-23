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
        return _item_patterns(visitor, node)
    if isinstance(node, ast.Assign):
        stored = _own_namespace(visitor, node.value)
        return ANY_NAME if stored and not _tracked(visitor, node) else ()
    if not isinstance(node, ast.Call):
        return ()
    if isinstance(node.func, ast.Attribute) and _own_namespace(
        visitor, node.func.value
    ):
        return _namespace_method_patterns(visitor, node)
    return ANY_NAME if _walks_own_module(visitor, node) else ()


def _item_patterns(visitor: SourceVisitor, item: ast.Subscript) -> tuple[str, ...]:
    if isinstance(item.ctx, ast.Load) and _own_namespace(visitor, item.value):
        return _computed_patterns(visitor, item, item.slice)
    return ()


def _namespace_method_patterns(
    visitor: SourceVisitor, call: ast.Call
) -> tuple[str, ...]:
    if call.func.attr == "get" and call.args:
        return _computed_patterns(visitor, call, call.args[0])
    whole = call.func.attr in _WHOLE_NAMESPACE_READS and not call.args
    return ANY_NAME if whole else ()


def _walks_own_module(visitor: SourceVisitor, call: ast.Call) -> bool:
    callee = _outside_name(visitor, call.func)
    if callee == "inspect.getmembers" and call.args:
        return _own_module(visitor, call.args[0])
    # Without a component, Fire exposes everything in the calling module.
    return callee in _FIRE_ENTRYPOINTS and not _names_component(call)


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
    callers = visitor.index.caller_names()
    texts = callers.passed_to(lookup, key)
    if texts is not None:
        texts -= callers.replaced_before_calls(lookup, visitor.module.names)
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
    name = _builtin_name(visitor, node)
    if name not in {"globals", "locals", "vars"} or node.keywords:
        return False
    if not node.args:
        return name == "globals" or visitor.owner is None
    return name == "vars" and len(node.args) == 1 and _own_module(visitor, node.args[0])


def _builtin_name(visitor: SourceVisitor, node: ast.AST) -> str | None:
    """The name ``node`` calls, unless the project binds that name itself."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
        return None
    name = node.func.id
    return None if name in visitor.local or name in visitor.module.bindings else name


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
