"""Ways in which PHP changes a variable without a plain assignment to it.

What is known about a variable ends when it changes. A reference, ``global``,
``unset()``, ``catch`` or a call that writes into its argument changes it where
the walk does not look, so nothing is recorded for such a variable. A loop is
read once, so what its body changes is unknown from the start.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator

from ._facts import SITE, State, Syntax, facts_in, root_of

_CALLS = {
    "function_call_expression",
    "member_call_expression",
    "scoped_call_expression",
}
_REFERENCES = {
    "by_ref",
    "reference_assignment_expression",
    "global_declaration",
    "static_variable_declaration",
    "unset_statement",
    "catch_clause",
}
CHANGING_NODES = _CALLS | _REFERENCES | {"dynamic_variable_name", "reference_modifier"}
_CALLABLES = {
    "program",
    "function_definition",
    "method_declaration",
    "anonymous_function",
    "arrow_function",
}
# Where each of these names the variables it sets.
_ASSIGNMENTS = {
    "assignment_expression": 0,
    "augmented_assignment_expression": 0,
    "update_expression": 0,
    "foreach_statement": 1,
}
# Builtins that write into an argument, with its position.
_WRITERS = {
    "preg_match": {2},
    "preg_match_all": {2},
    "parse_str": {1},
    "mb_parse_str": {1},
    "exec": {1},
    "str_replace": {3},
    "str_ireplace": {3},
    "preg_replace": {4},
    "preg_replace_callback": {4},
    "similar_text": {2},
    "sscanf": set(range(2, 12)),
    "getimagesize": {1},
    "fsockopen": {2, 3},
    "array_walk": {0},
}
# These create or overwrite variables whose names are not written down.
_OPENERS = {"extract"}


class IndirectChanges:
    def __init__(self, nodes: dict[str, list], syntax: Syntax) -> None:
        self.syntax = syntax
        self.scopes: dict[str, set[int]] = {}
        self.open_scopes: set[int] = set()
        self.writers = {name: set(places) for name, places in _WRITERS.items()}
        for modifier in nodes.get("reference_modifier", ()):
            self._add_writer(modifier.parent)
        for kind in _REFERENCES:
            for node in nodes.get(kind, ()):
                self._share(node)
        for kind in _CALLS:
            for node in nodes.get(kind, ()):
                self._read_call(node)
        for node in nodes.get("dynamic_variable_name", ()):
            self.open_scopes.add(_scope(node).start_byte)

    def keep_steady(self, facts: State, node) -> State:
        """The facts that only a visible assignment in this scope can end."""
        if not facts:
            return facts
        scope = None
        steady = {}
        for key, origins in facts.items():
            names = {root_of(key), *map(root_of, origins)}
            if self.open_scopes or not names.isdisjoint(self.scopes):
                scope = scope or _scope(node).start_byte
                if scope in self.open_scopes or any(
                    scope in self.scopes.get(name, ()) for name in names
                ):
                    continue
            steady[key] = origins
        return steady

    def _share(self, node) -> None:
        if node.type == "catch_clause":
            caught = node.child_by_field_name("name")
            names = [caught] if caught is not None else []
        else:
            names = list(_variables([node]))
        scope = _scope(node)
        scopes = {scope.start_byte}
        if node.parent.type == "anonymous_function_use_clause":
            scopes.add(_scope(scope).start_byte)
        for name in names:
            self.scopes.setdefault(self.syntax.key(name), set()).update(scopes)

    def _add_writer(self, parameter) -> None:
        listed = parameter.parent
        # ``function &name()`` returns a reference and has no such parameter.
        if listed is None or listed.type != "formal_parameters":
            return
        function = listed.parent.child_by_field_name("name")
        if function is None:
            return
        position = [item.start_byte for item in listed.named_children].index(
            parameter.start_byte
        )
        self.writers.setdefault(self.syntax.plain(function), set()).add(position)

    def _read_call(self, call) -> None:
        name = self.syntax.function(call).rpartition("\\")[2]
        if not name and call.type != "function_call_expression":
            name = self.syntax.plain(call.child_by_field_name("name"))
        if name in _OPENERS:
            self.open_scopes.add(_scope(call).start_byte)
        places = self.writers.get(name)
        if places is None:
            return
        for position, argument in enumerate(self.syntax.arguments(call)):
            if position in places:
                for variable in _variables([argument]):
                    self.scopes.setdefault(self.syntax.key(variable), set()).add(
                        _scope(call).start_byte
                    )


def forget_loop_changes(nodes: Iterable, state: State, syntax: Syntax) -> None:
    """Drop facts that a later turn of the loop made of ``nodes`` can end."""
    if not any(facts_in(state)):
        return
    replaced, extended = _assigned_in(nodes, syntax)
    for key in list(facts_in(state)):
        root = root_of(key)
        origins = set(map(root_of, state[key]))
        # Text that is added at the end leaves the site of an address alone.
        grows = root in extended and not key.endswith(f"[{SITE}]")
        if root in replaced or grows or origins & (replaced | extended):
            del state[key]


def _assigned_in(nodes: Iterable, syntax: Syntax) -> tuple[set[str], set[str]]:
    """Variables that get a new value, and those that only get text added."""
    replaced: set[str] = set()
    extended: set[str] = set()
    for node in _walk(nodes):
        place = _ASSIGNMENTS.get(node.type)
        if place is None:
            continue
        appends = node.type.startswith("augmented") and syntax.operator(node) == ".="
        names = extended if appends else replaced
        names.update(map(syntax.key, _variables([node.named_children[place]])))
    return replaced, extended


def _scope(node):
    """The function or file around ``node``, which is the file for unfinished code."""
    while node.parent is not None:
        node = node.parent
        if node.type in _CALLABLES:
            break
    return node


def _variables(nodes: Iterable) -> Iterator:
    return (node for node in _walk(nodes) if node.type == "variable_name")


def _walk(nodes: Iterable) -> Iterator:
    waiting = list(nodes)
    while waiting:
        node = waiting.pop()
        yield node
        waiting.extend(node.named_children)
