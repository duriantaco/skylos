"""Labels that say which part of a helper's parameter a value came from.

While a helper is summarised its parameter is labelled ``@param``. Reading one
field of it gives ``@param.field``, so a caller that passes an object literal
answers only for that field."""

from __future__ import annotations

PARAMETER = "@param"


def is_parameter(label: str) -> bool:
    return label == PARAMETER or label.startswith(f"{PARAMETER}.")


def field_label(label: str, field: str | None) -> str:
    return f"{PARAMETER}.{field}" if label == PARAMETER and field else label


def joined_label(left: str, right: str) -> str:
    """Two fields of one parameter together stand for the whole parameter."""
    differ = left != right and is_parameter(left) and is_parameter(right)
    return PARAMETER if differ else left


def field_of(label: str) -> str | None:
    return label.partition(".")[2] or None


def destructured_field(source: bytes, node, name: str) -> str | None:
    """``cmd`` for the name ``c`` in ``const { cmd: c = "ls" } = options``."""
    pattern = node.child_by_field_name("name") or node.child_by_field_name("left")
    if pattern is None or pattern.type != "object_pattern":
        return None
    for prop in pattern.named_children:
        bound = _without_default(prop)
        if bound.type == "shorthand_property_identifier_pattern":
            if _text(source, bound) == name:
                return name
        elif prop.type == "pair_pattern":
            value = _without_default(prop.child_by_field_name("value"))
            if value.type == "identifier" and _text(source, value) == name:
                return _text(source, prop.child_by_field_name("key"))
    return None


def _without_default(pattern):
    if pattern.type in {"assignment_pattern", "object_assignment_pattern"}:
        return pattern.child_by_field_name("left")
    return pattern


def _text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", "replace")
