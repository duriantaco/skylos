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
    find_object_method,
    literal_property,
)

_OWN_THIS = CALLED_TYPES - {"arrow_function"}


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


def _method(names, owner, callee, method: str):
    if owner.type == "this":
        body = _enclosing_class_body(callee)
        if body is None:
            literal = _enclosing_object(callee)
            return literal and find_object_method(literal, method, names.source)
        return find_class_method(body.parent, method, names.source, instance=True)
    value = declared_value(names, owner) if owner.type == "identifier" else owner
    if value is None:
        return None
    if value.type == "object":
        return find_object_method(value, method, names.source)
    if value.type in CLASS_TYPES:
        return find_class_method(value, method, names.source, instance=False)
    created = created_class(names, value)
    if created is None:
        return None
    return find_class_method(created, method, names.source, instance=True)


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
