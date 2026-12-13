"""Declared types that cross files: struct fields and function results."""

from __future__ import annotations

from dataclasses import replace

from ._security_bindings import REQUEST_TEXT, SYMBOLIC, UNKNOWN, Value
from .project_types import PROJECT, outer_type, reads_as_written, return_sources
from .value_facts import number
from .value_types import NUMERIC_TYPES

_HANDLES = frozenset({"Arc", "Box", "Rc"})
_OWNERS = frozenset({"enum", "struct", "union"})


def _text(node):
    return "" if node is None else node.text.decode("utf-8", "replace")


def _inner_type(node):
    """``T`` in ``&T`` and ``Arc<T>``."""
    while node is not None:
        if node.type == "reference_type":
            node = node.child_by_field_name("type")
            continue
        name = _text(node.child_by_field_name("type")).rsplit("::", 1)[-1]
        if node.type != "generic_type" or name not in _HANDLES:
            return node
        arguments = node.child_by_field_name("type_arguments")
        node = arguments.named_children[0] if arguments.named_children else None
    return None


class TypeFacts:
    def __init__(self, idx, module_api):
        self.idx = idx
        self.module_api = module_api
        self._fields = {}

    def fields(self, api):
        """The fields of the project struct ``api`` by name."""
        api = self.idx.type_aliases.get(api, api)
        if api not in self._fields:
            found = self.idx.structs.get(api)
            self._fields[api] = self._declared_fields(*found) if found else {}
        return self._fields[api]

    def _declared_fields(self, struct, module):
        body = struct.child_by_field_name("body")
        if body is None or body.type != "field_declaration_list":
            return {}
        found = {}
        for field in body.named_children:
            if field.type != "field_declaration":
                continue
            value = self._value(field.child_by_field_name("type"), module)
            name = _text(field.child_by_field_name("name"))
            # Fields of one name belong to different build configurations.
            single = name not in found and reads_as_written(field)
            found[name] = value if single else UNKNOWN
        return found

    def returned(self, entry):
        """The project type a function returns, carrying its arguments."""
        declared = entry.node.child_by_field_name("return_type")
        if declared is None:
            return None
        value = self._value(declared, entry.item.module, entry.owner_api)
        if PROJECT not in (value.kind or ""):
            return None
        return replace(value, sources=return_sources(entry.node))

    def _value(self, node, module, owner_api=None):
        prefix, node = outer_type(_inner_type(node), _text)
        node = _inner_type(node)
        name = _text(node)
        if name not in module.items and name in NUMERIC_TYPES:
            return number(UNKNOWN, prefix)
        if name not in module.items and name in {"String", "str"}:
            return Value(kind=prefix + REQUEST_TEXT)
        api = owner_api if name == "Self" else self._type_api(node, module)
        return Value(kind=prefix + PROJECT + api) if api else UNKNOWN

    def _type_api(self, node, module):
        names = {"scoped_type_identifier", "type_identifier"}
        if node is None or node.type not in names:
            return None
        found = self.idx.project.resolve(module, tuple(_text(node).split("::")))
        if len(found) != 1 or found[0][0] != "item" or found[0][1].kind not in _OWNERS:
            return None
        item = found[0][1]
        if item.module not in self.idx.roots:
            return None
        return f"{self.module_api(item.module, self.idx.crate_ids)}::{item.name}"
