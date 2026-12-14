"""Find a function by name inside a class body or an object literal."""

from __future__ import annotations

FUNCTION_TYPES = frozenset(
    {
        "arrow_function",
        "function_declaration",
        "function_expression",
        "function",
        "generator_function",
        "generator_function_declaration",
    }
)
CALLED_TYPES = FUNCTION_TYPES | {"method_definition"}
CLASS_TYPES = frozenset({"class_declaration", "abstract_class_declaration", "class"})
MAY_BE_REPLACED = object()


def node_text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _member_callable(member, method_name: str, source: bytes):
    if member.type == "method_definition":
        name = member.child_by_field_name("name")
        return (
            member
            if (name is not None and node_text(source, name) == method_name)
            else None
        )
    if member.type == "public_field_definition":
        name = member.child_by_field_name("name")
        val = member.child_by_field_name("value")
        is_fn = val is not None and val.type in FUNCTION_TYPES
        return (
            val
            if (is_fn and name is not None and node_text(source, name) == method_name)
            else None
        )
    return None


def find_class_method(class_node, method_name: str, source: bytes, *, instance: bool):
    body = class_node.child_by_field_name("body")
    if body is None:
        return None
    for member in reversed(body.named_children):
        static = any(child.type == "static" for child in member.children)
        if static == instance:
            continue
        hit = _member_callable(member, method_name, source)
        if hit is not None:
            return hit
    return None


def find_object_method(obj_node, method_name: str, source: bytes):
    for child in obj_node.named_children:
        if child.type == "method_definition":
            name = child.child_by_field_name("name")
            if name is not None and node_text(source, name) == method_name:
                return child
        elif child.type == "pair":
            key = child.child_by_field_name("key")
            val = child.child_by_field_name("value")
            if (
                key is not None
                and node_text(source, key).strip("'\"`") == method_name
                and val is not None
                and val.type in FUNCTION_TYPES
            ):
                return val
    return None


def literal_property(names, literal, wanted: str):
    """The node that gives ``wanted`` its value in an object literal. None
    without such a key, ``MAY_BE_REPLACED`` when a later spread, computed key
    or accessor decides."""
    for child in reversed(literal.named_children):
        key = _property_name(names, child)
        if key is MAY_BE_REPLACED:
            return MAY_BE_REPLACED
        if key != wanted:
            continue
        if any(token.type in {"get", "set"} for token in child.children):
            return MAY_BE_REPLACED
        return child.child_by_field_name("value") if child.type == "pair" else child
    return None


def _property_name(names, child):
    if child.type == "spread_element":
        return MAY_BE_REPLACED
    if child.type == "shorthand_property_identifier":
        return names.text(child)
    if child.type not in {"method_definition", "pair"}:
        return None
    key = child.child_by_field_name("name" if child.type != "pair" else "key")
    if key is None or key.type == "computed_property_name":
        return MAY_BE_REPLACED
    return names.text(key).strip("'\"")
