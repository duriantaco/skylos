"""Rust types that decide what a value can contain."""

from __future__ import annotations

from ._security_bindings import FIXED, FIXED_ITEMS, UNKNOWN, Value
from .web_model import NON_TEXT_TYPES

TYPE_ITEMS = frozenset({"enum_item", "struct_item", "union_item"})
NUMERIC_TYPES = NON_TEXT_TYPES - {"bool", "char"}
_OUTER_TYPES = {"Option": "option_", "Result": "result_"}
_COMMENTS = frozenset({"line_comment", "block_comment"})
_ARRAY, _GENERIC, _REFERENCE = "array_type", "generic_type", "reference_type"


def _unshadowed(name, state):
    return not any(name in frame for frame in state.frames)


def _type_text(node):
    return "" if node is None else node.text.decode("utf-8", "replace")


def is_numeric_type(node, state):
    name = _type_text(node)
    if name in NUMERIC_TYPES:
        return _unshadowed(name, state)
    return (state.resolve(name) or "").startswith("std::num::NonZero")


def _type_arguments(node):
    arguments = node.child_by_field_name("type_arguments")
    return [
        child
        for child in (arguments.named_children if arguments is not None else ())
        if child.type not in _COMMENTS | {"lifetime"}
    ]


def declared_number(node, state):
    """``""`` for a numeric type, ``"option_"``/``"result_"`` for one inside
    ``Option``/``Result``, and None for every other type."""
    if node is None:
        return None
    if node.type == _REFERENCE:
        return declared_number(node.child_by_field_name("type"), state)
    if node.type != _GENERIC:
        return "" if is_numeric_type(node, state) else None
    outer = _type_text(node.child_by_field_name("type"))
    arguments = _type_arguments(node)
    if outer not in _OUTER_TYPES or not arguments or not _unshadowed(outer, state):
        return None
    return _OUTER_TYPES[outer] if is_numeric_type(arguments[0], state) else None


_CONTAINER_NAMES = {
    "std::collections::": ("HashMap", "HashSet", "BTreeMap", "BTreeSet", "VecDeque"),
    "std::collections::hash_map::": ("HashMap",),
    "std::collections::hash_set::": ("HashSet",),
    "std::collections::btree_map::": ("BTreeMap",),
    "std::collections::btree_set::": ("BTreeSet",),
    "std::vec::": ("Vec",),
}
CONTAINERS = frozenset(
    prefix + name for prefix, names in _CONTAINER_NAMES.items() for name in names
)
CONTAINER_CONSTRUCTORS = frozenset(
    f"{container}::{name}" for container in CONTAINERS for name in ("from", "from_iter")
)
# Statics of these types are filled before or at their first use and never change.
_STATIC_CONTAINERS = CONTAINERS | {
    "phf::Map",
    "phf::Set",
    "phf::OrderedMap",
    "phf::OrderedSet",
}
_LAZY_STATICS = frozenset(
    {"std::sync::LazyLock", "once_cell::sync::Lazy", "once_cell::unsync::Lazy"}
)


def _fixed_element(node, state):
    if node.type == _REFERENCE:
        return not any(
            child.type == "mutable_specifier" for child in node.named_children
        ) and _fixed_element(node.child_by_field_name("type"), state)
    if node.type == "tuple_type":
        return all(
            _fixed_element(child, state)
            for child in node.named_children
            if child.type not in _COMMENTS
        )
    if node.type == _ARRAY:
        return _fixed_element(node.child_by_field_name("element"), state)
    name = _type_text(node)
    return name in NUMERIC_TYPES | {"str", "char"} and _unshadowed(name, state)


def _constant_container(node, state, *, lazy):
    if node.type != _GENERIC:
        return False
    owner = state.resolve(_type_text(node.child_by_field_name("type")))
    arguments = _type_arguments(node)
    if lazy and owner in _LAZY_STATICS and arguments:
        return _constant_container(arguments[0], state, lazy=False)
    return (
        owner in _STATIC_CONTAINERS
        and bool(arguments)
        and all(_fixed_element(argument, state) for argument in arguments)
    )


def constant_item(node, state):
    """The value of a ``const`` or ``static`` item, from its type: only plain
    text and numbers, which nothing can change while the program runs."""
    if any(child.type == "mutable_specifier" for child in node.named_children):
        return UNKNOWN
    declared = node.child_by_field_name("type")
    while declared is not None and declared.type == _REFERENCE:
        declared = declared.child_by_field_name("type")
    if declared is None:
        return UNKNOWN
    if declared.type == _ARRAY:
        listed = _fixed_element(declared, state)
    else:
        listed = _constant_container(
            declared, state, lazy=node.type == "static_item"
        )
    if listed:
        return Value(kind=FIXED_ITEMS)
    return Value(kind=FIXED) if _fixed_element(declared, state) else UNKNOWN


def is_container_type(node, state):
    """A type that only stores the fixed values collected into it."""
    while node is not None and node.type == _REFERENCE:
        node = node.child_by_field_name("type")
    if node is None or node.type == _ARRAY:
        return node is not None
    owner = node.child_by_field_name("type") if node.type == _GENERIC else node
    name = _type_text(owner)
    resolved = state.resolve(name)
    if resolved is None and _unshadowed(name, state):
        return name in {"str", "char", "Option", "Result"} | NUMERIC_TYPES
    return resolved in CONTAINERS | {"std::string::String"}
