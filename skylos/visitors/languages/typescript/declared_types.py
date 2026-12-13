"""Declared TypeScript types whose every value is a number, a boolean or one of
the listed literals."""

from __future__ import annotations

from .express_taint import _FileContext, _iter_nodes, _text, _unwrap

_MAX_DEPTH = 6
_TYPE_DECLARATIONS = frozenset(
    {"enum_declaration", "interface_declaration", "type_alias_declaration"}
)
_WRAPPERS = frozenset({"type_annotation", "parenthesized_type", "readonly_type"})
_OBJECT_TYPES = frozenset({"object_type", "interface_body"})
_FIXED_NAMES = frozenset({"number", "boolean", "bigint", "null", "undefined"})


def _first(node):
    return next(iter(node.named_children), None)


def _bare(node):
    while node is not None and node.type in _WRAPPERS:
        node = _first(node)
    return node


def is_array_type(node) -> bool:
    node = _bare(node)
    return node is not None and node.type == "array_type"


class DeclaredTypes:
    def __init__(self, ctx: _FileContext) -> None:
        self.source = ctx.source
        self._declared: dict[str, object] = {}
        for node in _iter_nodes(ctx.root):
            if node.type in _TYPE_DECLARATIONS:
                name = _text(self.source, node.child_by_field_name("name"))
                # A second declaration merges or shadows: neither is followed.
                self._declared[name] = None if name in self._declared else node

    def is_fixed(self, node, depth: int = 0) -> bool:
        node = _bare(node)
        if node is None or depth > _MAX_DEPTH:
            return False
        if node.type == "union_type":
            return all(self.is_fixed(child, depth + 1) for child in node.named_children)
        if node.type == "literal_type":
            return True
        if node.type == "predefined_type":
            return _text(self.source, node) in _FIXED_NAMES
        if node.type == "type_identifier":
            return self._is_fixed_name(_text(self.source, node), depth)
        return False

    def _is_fixed_name(self, name: str, depth: int) -> bool:
        if name not in self._declared:
            return name == "Date"
        declared = self._declared[name]
        if declared is not None and declared.type == "type_alias_declaration":
            return self.is_fixed(declared.child_by_field_name("value"), depth + 1)
        return self.is_enum(name)

    def is_enum(self, name: str) -> bool:
        """``name`` is an enum of this file whose members are all literals."""
        node = self._declared.get(name)
        if node is None or node.type != "enum_declaration":
            return False
        return all(
            child.type != "enum_assignment"
            or _unwrap(child.child_by_field_name("value")).type in {"string", "number"}
            for child in node.child_by_field_name("body").named_children
        )

    def is_fixed_list(self, node) -> bool:
        node = _bare(node)
        if node is None:
            return False
        if node.type == "array_type":
            return self.is_fixed(_first(node))
        if node.type != "generic_type":
            return False
        name = _text(self.source, node.child_by_field_name("name"))
        arguments = node.child_by_field_name("type_arguments")
        return name in {"Array", "ReadonlyArray"} and all(
            map(self.is_fixed, arguments.named_children)
        )

    def member(self, node, name: str):
        """The type of ``name`` in an object type; None when it is not known."""
        for child in self._members(_bare(node)):
            if child.type == "property_signature" and name == _text(
                self.source, child.child_by_field_name("name")
            ):
                return child.child_by_field_name("type")
        return None

    def _members(self, node) -> list:
        if node is not None and node.type == "type_identifier":
            declared = self._declared.get(_text(self.source, node))
            if declared is None or declared.type == "enum_declaration":
                return []
            node = declared.child_by_field_name("value") or declared.child_by_field_name(
                "body"
            )
        if node is None or node.type not in _OBJECT_TYPES:
            return []
        return node.named_children
