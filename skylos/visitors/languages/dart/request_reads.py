"""What one Dart function reads from a request."""

from __future__ import annotations

import re

from .fixed_values import text
from .request_types import IO, LIMITED, SEGMENT, SHELF
from .rule_levels import CLEAN, DIGITS, PATH, ROOTED, ROUTED, TEXT, URL

_ADDRESSES = frozenset({"requestedUri", "uri", "url"})
_MEMBERS = {
    SHELF: frozenset({"headers", "headersAll", "requestedUri", "url"}),
    IO: frozenset({"cookies", "headers", "requestedUri", "uri"}),
}
_CALLS = {SHELF: frozenset({"read", "readAsString"}), IO: frozenset({"transform"})}
_PARSED = re.compile(r"Uri\.(?:p|tryP)arse\((\w+)\)!?")
_KEY = re.compile(r"\[\s*r?(['\"])([^'\"$]+)\1\s*\]")


class RequestReads:
    """``names`` maps each variable that always holds a request to its kind."""

    def __init__(self, types, names, parts):
        self.types = types
        self.names = types.requests(parts, names.declared)
        self.parsed_from = {}
        for part in parts:
            if part.type == "initialized_variable_definition":
                self._add_parsed(part, names)

    def _add_parsed(self, node, names):
        """``x`` by the name of ``uri`` in ``final uri = Uri.parse(x);``."""
        name = text(node.child_by_field_name("name"))
        value = "".join(map(text, node.children_by_field_name("value")))
        found = _PARSED.fullmatch(value)
        if found and names.declared[name] == 1 and not names.assigned & {name, found[1]}:
            self.parsed_from[name] = found[1]

    # --- package:path ---------------------------------------------------------

    def path_function(self, base, operations):
        """``join`` for ``p.join(..)`` or ``join(..)``, when it is all there is."""
        prefixes = self.types.path_prefixes
        if len(operations) != 1 or operations[0][0] != "call" or not prefixes:
            return None
        name = operations[0][1]
        if name is None:
            return text(base) if "" in prefixes else None
        return name if f"{text(base)}." in prefixes else None

    # --- requests -------------------------------------------------------------

    def address(self, name, operation, rule):
        """The level of ``request.url`` and the like, or None.

        ``Uri`` removes ``..`` steps from the path of a full address. The path of
        ``HttpRequest.uri`` is what the client sent; it starts with ``/`` unless
        the client is hostile.
        """
        kind, (operation_kind, member, _node) = self.names.get(name), operation
        if kind is None or operation_kind != "member" or member not in _ADDRESSES:
            return None
        if rule == PATH:
            return ROOTED if kind == IO and member == "uri" else ROUTED
        if rule == URL and member != "url":
            return ROOTED
        return TEXT

    def read(self, name, operation, rule):
        """The level of any data read from a request, or ``CLEAN``."""
        level = self.address(name, operation, rule)
        if level is not None:
            return level
        kind, (operation_kind, member, _node) = self.names[name], operation
        if operation_kind == "member" and member in _MEMBERS[kind]:
            return TEXT
        if operation_kind == "call" and member in _CALLS[kind]:
            return TEXT
        return CLEAN

    def route_value(self, name, operations, rule):
        """``request.params['id']``, a value that the route matched."""
        if self.names.get(name) != SHELF or len(operations) < 2:
            return None
        if operations[0][:2] != ("member", "params") or operations[1][0] != "index":
            return None
        key = _KEY.search(text(operations[1][2]))
        known = self.types.route_values.get(key[2], ()) if key else ()
        return matched(known or {SEGMENT}, rule)

    def parameters(self, function, rule):
        """The levels of the route values that a function receives."""
        found = self.types.values_of(function, self.names)
        return {name: matched(allowed, rule) for name, allowed in found.items()}


def matched(allowed, rule):
    """The level of a route value. It is still percent-encoded, so one without
    ``/`` cannot leave a folder."""
    if allowed == {LIMITED}:
        return CLEAN
    if rule == PATH:
        return DIGITS if SEGMENT in allowed and len(allowed) == 1 else ROUTED
    return TEXT
