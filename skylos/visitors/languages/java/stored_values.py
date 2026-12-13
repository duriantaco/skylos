"""Follow request data through local lists, maps and string builders.

A container that received request data is tainted by its name, like any other
value. Next to that, the entries of a list or map are known one by one for as
long as the method only used it in ways modeled here, so that
``values.get(0)`` can be told apart from ``values.get(1)``.
"""

from __future__ import annotations

from . import models
from .value_facts import JavaTaint

TEXT_BUILDER_TYPES = frozenset({"StringBuffer", "StringBuilder", "StringJoiner"})
_QUEUE_TYPES = frozenset({"ArrayDeque", "Deque", "Queue", "Stack", "Vector"})
_CONTAINER_TYPES = models.LIST_AND_SET_TYPES | models.MAP_TYPES | _QUEUE_TYPES
_STORING_METHODS = frozenset(
    {
        "add",
        "addAll",
        "addFirst",
        "addLast",
        "offer",
        "push",
        "put",
        "putAll",
        "putIfAbsent",
        "replaceAll",
        "set",
    }
)
_DROPPING_METHODS = frozenset(
    {"clear", "poll", "pop", "remove", "removeAll", "removeIf", "retainAll", "sort"}
)
CHANGING_METHODS = _STORING_METHODS | _DROPPING_METHODS | {"append", "insert"}


class StoredValues:
    def __init__(self, analyzer) -> None:
        self._analyzer = analyzer

    def assign(self, name: str, value_node, state) -> None:
        """Start over for a variable that now holds ``value_node``."""
        self.forget_entries(name, state)
        analyzer = self._analyzer
        created = analyzer._object_creation_type(value_node) or ""
        if created not in _CONTAINER_TYPES:
            return
        if not analyzer._object_creation_args(value_node):
            state.list_entries[name] = []

    @staticmethod
    def forget_entries(name: str, state) -> None:
        state.list_entries.pop(name, None)
        for key in [key for key in state.map_entries if key[0] == name]:
            del state.map_entries[key]

    def change(self, call, state) -> bool:
        """Apply a call that changes a container. Returns whether it was one."""
        analyzer = self._analyzer
        builder = self.builder_root(call, state)
        if builder is not None:
            self._append(builder, call, state)
            return True
        method = analyzer._call_name(call)
        receiver = call.child_by_field_name("object")
        if method not in CHANGING_METHODS or receiver is None:
            return False
        if receiver.type != "identifier":
            return False
        if method == "addAll" and analyzer._text(receiver) == "Collections":
            return self._add_all(call, state)
        if analyzer._expr_type(receiver, state) not in _CONTAINER_TYPES:
            return False
        name = analyzer._text(receiver)
        args = analyzer._call_args(call)
        if method in _STORING_METHODS:
            self._store(name, method, args, state)
        else:
            self._drop(name, method, args, state)
        return True

    def read(self, call, state) -> JavaTaint | None:
        """The facts of ``list.get(1)`` or ``map.get("key")`` if the entry is
        known."""
        analyzer = self._analyzer
        name = analyzer._receiver_name(call)
        args = analyzer._call_args(call)
        if analyzer._call_name(call) != "get" or name is None or len(args) != 1:
            return None
        key = analyzer._string_literal_value(args[0])
        if key is not None:
            entry = state.map_entries.get((name, key))
            return None if entry is None else entry.unfixed()
        index = analyzer._eval_constant(args[0], state)
        entries = state.list_entries.get(name, [])
        if isinstance(index, int) and 0 <= index < len(entries):
            return entries[index].unfixed()
        return None

    def builder_root(self, call, state) -> str | None:
        """``sql.append(" WHERE n = '").append(name)`` changes ``sql``: walk the
        chain down to a local string builder."""
        analyzer = self._analyzer
        node = call
        while node is not None and node.type == "method_invocation":
            if analyzer._call_name(node) not in {"append", "insert", "add"}:
                return None
            if not analyzer._call_args(node):
                return None
            node = analyzer._strip_parentheses(node.child_by_field_name("object"))
        if node is None or node.type != "identifier":
            return None
        name = analyzer._text(node)
        return name if state.object_types.get(name) in TEXT_BUILDER_TYPES else None

    def _append(self, name: str, call, state) -> None:
        analyzer = self._analyzer
        args = analyzer._call_args(call)
        if not analyzer._args_tainted(args, state):
            return
        is_limited = name in state.word_vars or name not in state.tainted_vars
        adds_words = all(analyzer.limited.is_made_of_words(arg, state) for arg in args)
        if is_limited and adds_words and self._is_only_built_here(call):
            state.word_vars.add(name)
        else:
            state.word_vars.discard(name)
        self._taint(name, state)
        if analyzer._call_name(call) == "insert":
            state.fixed_host_vars.discard(name)

    def _is_only_built_here(self, call) -> bool:
        """Whether no other code gets the builder and could add to it."""
        node = call
        while node.type == "method_invocation":
            node = self._analyzer._strip_parentheses(node.child_by_field_name("object"))
        bindings = self._analyzer.values.bindings
        binding = bindings.binding(node)
        return binding is not None and all(
            mention.parent.type == "method_invocation"
            and self._analyzer._same_node(
                mention.parent.child_by_field_name("object"), mention.node
            )
            for mention in bindings.mentions(binding)
        )

    def _taint(self, name: str, state) -> None:
        state.tainted_vars.add(name)
        state.xss_safe_vars.discard(name)
        self._analyzer.control.record(state)

    def _add_all(self, call, state) -> bool:
        """``Collections.addAll(values, a, b)``"""
        args = self._analyzer._call_args(call)
        if not args or args[0].type != "identifier":
            return False
        self._store(self._analyzer._text(args[0]), "addAll", args[1:], state)
        return True

    def _store(self, name: str, method: str, args: list, state) -> None:
        analyzer = self._analyzer
        facts = [analyzer._expr_facts(arg, state) for arg in args]
        if method in {"put", "putIfAbsent"}:
            facts = facts[1:]
            self._store_under_key(name, method, args, facts, state)
        elif method == "add" and len(args) == 1 and name in state.list_entries:
            state.list_entries[name] = [*state.list_entries[name], *facts]
        else:
            self.forget_entries(name, state)
        if any(value.tainted for value in facts):
            self._taint(name, state)

    def _store_under_key(self, name, method, args, facts, state) -> None:
        key = self._analyzer._string_literal_value(args[0]) if args else None
        if key is None or len(facts) != 1:
            self.forget_entries(name, state)
            return
        stored = facts[0]
        if method == "putIfAbsent":
            old = state.map_entries.get((name, key), JavaTaint())
            stored = JavaTaint.combine([old, stored])
        state.map_entries[(name, key)] = stored

    def assign_element(self, target, value_node, state) -> None:
        """``names[0] = value``"""
        analyzer = self._analyzer
        while target.type == "array_access":
            target = target.child_by_field_name("array")
        name = analyzer._assignment_target_name(target)
        if name and analyzer._expr_facts(value_node, state).tainted:
            self._taint(name, state)

    def _without(self, name: str, position, state) -> list[JavaTaint] | None:
        entries = state.list_entries.get(name, [])
        index = self._analyzer._eval_constant(position, state)
        if type(index) is int and 0 <= index < len(entries):
            return entries[:index] + entries[index + 1 :]
        return None

    def _drop(self, name: str, method: str, args: list, state) -> None:
        entries = [] if method == "clear" else None
        if method == "remove" and len(args) == 1:
            key = self._analyzer._string_literal_value(args[0])
            if key is not None and name not in state.list_entries:
                state.map_entries.pop((name, key), None)
                return
            entries = self._without(name, args[0], state)
        self.forget_entries(name, state)
        if entries is not None:
            state.list_entries[name] = entries
            if not any(entry.tainted for entry in entries):
                state.tainted_vars.discard(name)
