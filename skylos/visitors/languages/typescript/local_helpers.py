"""Functions and methods of the same file that a request handler calls."""

from __future__ import annotations

from ._helper_targets import _enclosing_class_body
from .js_module_names import unwrap

_FUNCTIONS = frozenset(
    {
        "arrow_function",
        "function",
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
    }
)
_CLASSES = frozenset({"abstract_class_declaration", "class", "class_declaration"})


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


def local_callable(names, callee):
    """``(function node, label)`` of a same-file callee, or None."""
    if callee.type == "identifier":
        function = declared_value(names, callee)
        if function is None or function.type not in _FUNCTIONS:
            return None
        return function, names.text(callee)
    if callee.type != "member_expression":
        return None
    owner = unwrap(callee.child_by_field_name("object"))
    prop = callee.child_by_field_name("property")
    if owner is None or prop is None:
        return None
    function = _method(names, owner, callee, names.text(prop))
    return None if function is None else (function, names.text(callee))


def _method(names, owner, callee, method: str):
    from .helper_sinks import _find_class_method, _find_object_method

    if owner.type == "this":
        body = _enclosing_class_body(callee)
        if body is None:
            return None
        return _find_class_method(body.parent, method, names.source, instance=True)
    value = declared_value(names, owner) if owner.type == "identifier" else owner
    if value is None:
        return None
    if value.type == "object":
        return _find_object_method(value, method, names.source)
    if value.type in _CLASSES:
        return _find_class_method(value, method, names.source, instance=False)
    created = _created_class(names, value)
    if created is None:
        return None
    return _find_class_method(created, method, names.source, instance=True)


def _created_class(names, value):
    if value.type != "new_expression":
        return None
    constructor = unwrap(value.child_by_field_name("constructor"))
    if constructor is None or constructor.type != "identifier":
        return None
    declared = declared_value(names, constructor)
    return declared if declared is not None and declared.type in _CLASSES else None


def passed_value(ctx, arg, field: str | None):
    """The expression a caller passes for ``field`` of this argument; the
    argument itself when its fields are not spelled out."""
    if field is None:
        return arg
    literal = _object_literal(ctx, unwrap(arg))
    if literal is None:
        return arg
    for child in reversed(literal.named_children):
        if child.type == "spread_element":
            return arg
        if child.type == "shorthand_property_identifier":
            if ctx.module_names.text(child) == field:
                return child
        elif child.type == "pair":
            key = child.child_by_field_name("key")
            if key is None or key.type == "computed_property_name":
                return arg
            if ctx.module_names.text(key).strip("'\"") == field:
                return child.child_by_field_name("value")
    return None


def _object_literal(ctx, node):
    if node is not None and node.type == "identifier":
        node = declared_value(ctx.module_names, node)
    return node if node is not None and node.type == "object" else None
