"""Functions and methods of the same file that a request handler calls."""

from __future__ import annotations

from ._helper_targets import _enclosing_class_body
from .js_module_names import unwrap
from .member_lookup import (
    CALLED_TYPES,
    CLASS_TYPES,
    FUNCTION_TYPES,
    MAY_BE_REPLACED,
    find_class_method,
    literal_property,
)

_OWN_THIS = CALLED_TYPES - {"arrow_function"}
_MAX_FACTORY_DEPTH = 4
_NULLISH_NODE_TYPES = frozenset({"null", "undefined"})


def declared_value(names, ident):
    """The function, class or initial value the one visible declaration of a
    never-reassigned name holds."""
    found = names.binding(ident)
    if found is None:
        return None
    kind, value, *_, declared = found
    if kind == "declaration":
        return declared.parent
    return unwrap(value) if kind in {"const", "let", "var"} else None


def local_callable(ctx, callee):
    """``(function node, label)`` of a same-file callee, or None."""
    names = ctx.module_names
    if callee.type == "identifier":
        function = declared_value(names, callee)
        is_function = function is not None and function.type in FUNCTION_TYPES
        return (function, names.text(callee)) if is_function else None
    if callee.type != "member_expression":
        return None
    owner = unwrap(callee.child_by_field_name("object"))
    prop = callee.child_by_field_name("property")
    if owner is None or prop is None:
        return None
    method = names.text(prop)
    function = _method(names, owner, callee, method)
    if function is None:
        function = _own_export(ctx, owner, method)
    return None if function is None else (function, names.text(callee))


def _own_export(ctx, owner, name: str):
    """``exports.read(...)`` inside the file that exports ``read``."""
    if not ctx.commonjs.is_module_object(owner):
        return None
    exported = ctx.commonjs.find(name)
    if exported is None or exported.node is None:
        return None
    return exported.node if exported.node.type in CALLED_TYPES else None


def unwrap_await(node):
    """Unwrap parentheses, TypeScript assertions, and ``await`` expressions."""
    for _ in range(8):
        node = unwrap(node)
        if node is None or node.type != "await_expression":
            return node
        inner = next(
            (child for child in node.named_children if child.type != "comment"),
            None,
        )
        if inner is None:
            return node
        node = inner
    return unwrap(node)


def resolve_object_method_binding(names, obj_node, method: str):
    """Find ``method`` on an object literal, including shorthand/identifier refs."""
    prop = literal_property(names, obj_node, method)
    if prop is None or prop is MAY_BE_REPLACED:
        return None
    prop = unwrap(prop)
    if prop is None:
        return None
    if prop.type in CALLED_TYPES:
        return prop
    if prop.type in {"identifier", "shorthand_property_identifier"}:
        bound = declared_value(names, prop)
        return bound if bound is not None and bound.type in CALLED_TYPES else None
    return None


def direct_return_expressions(fn_node) -> list:
    """Return expressions belonging directly to ``fn_node`` (skipping nested functions)."""
    body = fn_node.child_by_field_name("body")
    if body is None:
        return []
    if body.type != "statement_block":
        return [body]
    returns = []
    stack = [body]
    while stack:
        node = stack.pop()
        if node is not body and node.type in CALLED_TYPES:
            continue
        if node.type == "return_statement":
            expr = next((c for c in node.named_children if c.type != "comment"), None)
            if expr is not None:
                returns.append(expr)
        stack.extend(reversed(node.named_children))
    return returns


def non_nullish_returns(fn_node) -> list:
    out = []
    for expr in direct_return_expressions(fn_node):
        inner = unwrap(expr)
        if inner is not None and inner.type not in _NULLISH_NODE_TYPES:
            out.append(expr)
    return out


def _follow_local_value(names, node, limit: int = _MAX_FACTORY_DEPTH):
    seen: set[int] = set()
    cur = unwrap_await(node)
    for _ in range(limit):
        if cur is None or cur.type != "identifier" or cur.id in seen:
            return cur
        seen.add(cur.id)
        cur = unwrap_await(declared_value(names, cur))
    return cur


def _resolve_returned_method(names, expr, method: str, depth: int, seen: set[int]):
    if depth >= _MAX_FACTORY_DEPTH:
        return None
    val = _follow_local_value(names, expr)
    if val is None:
        return None
    if val.type == "object":
        return resolve_object_method_binding(names, val, method)
    created = created_class(names, val)
    if created is not None:
        return find_class_method(created, method, names.source, instance=True)
    if val.type == "call_expression":
        return resolve_local_call_method(names, val, method, depth + 1, seen)
    return None


def _unique_returned_method(names, returns, method: str, depth: int, active: set[int]):
    resolved = None
    for expr in returns:
        hit = _resolve_returned_method(names, expr, method, depth + 1, active)
        if hit is None:
            return None
        if resolved is not None and hit.id != resolved.id:
            return None
        resolved = hit
    return resolved


def resolve_factory_method(
    names, fn_node, method: str, depth: int = 0, seen: set[int] | None = None
):
    """Resolve ``method`` on the object/instance returned by local factory ``fn_node``."""
    if depth >= _MAX_FACTORY_DEPTH or fn_node is None or fn_node.type not in CALLED_TYPES:
        return None
    active = set() if seen is None else set(seen)
    if fn_node.id in active:
        return None
    active.add(fn_node.id)
    returns = non_nullish_returns(fn_node)
    return _unique_returned_method(names, returns, method, depth, active) if returns else None


def _callee_local_function(names, callee, depth: int, seen: set[int] | None):
    if callee.type == "identifier":
        return declared_value(names, callee)
    if callee.type != "member_expression":
        return None
    owner = unwrap(callee.child_by_field_name("object"))
    prop = callee.child_by_field_name("property")
    if owner is None or prop is None:
        return None
    return _method(names, owner, callee, names.text(prop), depth + 1, seen)


def resolve_local_call_method(
    names, call_node, method: str, depth: int = 0, seen: set[int] | None = None
):
    """Resolve ``createSvc(...).method`` when ``createSvc`` is a same-file factory."""
    if depth >= _MAX_FACTORY_DEPTH:
        return None
    call = unwrap_await(call_node)
    if call is None or call.type != "call_expression":
        return None
    callee = unwrap(call.child_by_field_name("function"))
    if callee is None:
        return None
    fn = _callee_local_function(names, callee, depth, seen)
    if fn is None or fn.type not in CALLED_TYPES:
        return None
    return resolve_factory_method(names, fn, method, depth, seen)


def _method(
    names, owner, callee, method: str, depth: int = 0, seen: set[int] | None = None
):
    if depth >= _MAX_FACTORY_DEPTH:
        return None
    if owner.type == "this":
        body = _enclosing_class_body(callee)
        if body is None:
            literal = _enclosing_object(callee)
            return literal and resolve_object_method_binding(names, literal, method)
        return find_class_method(body.parent, method, names.source, instance=True)
    value = _follow_local_value(names, owner)
    if value is None:
        return None
    if value.type == "object":
        return resolve_object_method_binding(names, value, method)
    if value.type in CLASS_TYPES:
        return find_class_method(value, method, names.source, instance=False)
    created = created_class(names, value)
    if created is not None:
        return find_class_method(created, method, names.source, instance=True)
    if value.type == "call_expression":
        return resolve_local_call_method(names, value, method, depth + 1, seen)
    return None


def _enclosing_object(node):
    """The object literal whose method ``this`` is used in."""
    while node is not None and node.type not in _OWN_THIS:
        node = node.parent
    if node is None or node.type == "method_definition":
        owner = node.parent if node is not None else None
    else:
        owner = node.parent.parent if node.parent.type == "pair" else None
    return owner if owner is not None and owner.type == "object" else None


def created_class(names, value):
    """``Service`` of ``new Service()``, declared in this file."""
    if value.type != "new_expression":
        return None
    constructor = unwrap(value.child_by_field_name("constructor"))
    if constructor is None or constructor.type != "identifier":
        return None
    declared = declared_value(names, constructor)
    return declared if declared is not None and declared.type in CLASS_TYPES else None


def passed_value(ctx, arg, field: str | None):
    """The expression a caller passes for ``field`` of this argument; the
    argument itself when its fields are not spelled out."""
    if field is None:
        return arg
    literal = _object_literal(ctx, unwrap(arg))
    if literal is None:
        return arg
    value = literal_property(ctx.module_names, literal, field)
    return arg if value is MAY_BE_REPLACED else value


def _object_literal(ctx, node):
    if node is not None and node.type == "identifier":
        node = declared_value(ctx.module_names, node)
    return node if node is not None and node.type == "object" else None
