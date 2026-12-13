"""What Rust calls return: parsed numbers, wrapped values, fixed collections."""

from __future__ import annotations

from dataclasses import replace

from . import value_methods
from ._security_bindings import (
    FIXED,
    FIXED_ITEMS,
    NUMBER,
    REQUEST_TEXT,
    STRING_KINDS,
    Value,
    joined,
)
from .value_facts import fixed, number, released, truth
from .value_types import (
    CONTAINER_CONSTRUCTORS,
    declared_number,
    is_container_type,
    is_numeric_type,
)

_NUMBER_PARSERS = {
    "from": "",
    "from_str": "result_",
    "from_str_radix": "result_",
    "try_from": "result_",
}
_WRAPPERS = {"Some": "option_", "Ok": "result_"}


def _type_arguments(node):
    return [] if node is None else node.named_children


def _wrapped(value, prefix):
    if fixed(value):
        return replace(value, kind=FIXED, literal=None, items=())
    if value.items or value.kind not in {NUMBER, REQUEST_TEXT}:
        return None
    return replace(value, kind=prefix + value.kind)


class CallValues:
    def standard_method(self, name):
        """No type or trait of this file defines a method called ``name``."""
        return name not in self.trait_signatures and all(
            impl is None for _node, impl in self.local_functions.get(name, ())
        )

    def library_method(self, name):
        """No trait of this file adds a method called ``name`` to a library
        type."""
        return name not in self.trait_signatures and not any(
            impl is not None
            and (impl.type == "trait_item" or self.field(impl, "trait") is not None)
            for _node, impl in self.local_functions.get(name, ())
        )

    def standard_parse(self, receiver):
        if (receiver.kind or "").startswith("project_type:"):
            return False
        return receiver.kind in STRING_KINDS or self.standard_method("parse")

    def parsed_value(self, receiver, type_arguments, state):
        """``text.parse::<T>()`` for a number or a bool, or None."""
        targets = _type_arguments(type_arguments)
        if len(targets) != 1 or not self.standard_parse(receiver):
            return None
        if is_numeric_type(targets[0], state):
            return number(receiver, "result_")
        return truth([receiver]) if self.text(targets[0]) == "bool" else None

    def collected_value(self, value, type_arguments, state):
        targets = _type_arguments(type_arguments)
        if targets and not is_container_type(targets[0], state):
            return released(value)
        return value

    def constructed_value(self, callee, api, args, state):
        """A number, a wrapped value or a fixed collection a call builds."""
        if not args:
            return None
        prefix = self._number_parser(callee, state)
        if prefix is not None:
            return number(joined(args), prefix)
        if len(args) != 1:
            return None
        if api in CONTAINER_CONSTRUCTORS and fixed(args[0]):
            return Value(kind=FIXED_ITEMS)
        name = self.text(callee)
        if name in _WRAPPERS and not any(name in frame for frame in state.frames):
            return _wrapped(args[0], _WRAPPERS[name])
        return None

    def _number_parser(self, callee, state):
        """The wrapper around the number in the result of ``i64::from_str``."""
        owner = self.field(callee, "path")
        if owner is not None and owner.type == "bracketed_type":
            owner = self.field(owner.named_children[0], "type")
        if owner is None or not is_numeric_type(owner, state):
            return None
        return _NUMBER_PARSERS.get(self.text(self.field(callee, "name")))

    def helper_number(self, targets, args, state):
        """What a function of this file returns when its type is a number."""
        if len(targets) != 1:
            return None
        declared = self.field(targets[0][0], "return_type")
        prefix = declared_number(declared, state)
        return None if prefix is None else number(joined(args), prefix)

    def method_value(self, receiver_node, receiver, name, args, state):
        outcome = value_methods.call(receiver, name, args)
        if outcome is None:
            return None
        result, after = outcome
        if after is not receiver and receiver_node.type == "identifier":
            state.assign(self.text(receiver_node), after)
        return result
