"""Strings, collections and operators that carry request data."""

from __future__ import annotations

from dataclasses import replace

from .checks import checked
from .library import CLASS_LOOKUPS
from .syntax import CallSyntax, key_text
from .text_calls import added as extended
from .text_calls import (
    copied_parameters,
    formatted,
    keeps_text,
    list_of,
    lookup,
    text_result,
)
from .values import HOST_OF, UNKNOWN, Value, all_taints, concat, join

_APPENDS = frozenset({"<<", "append", "concat", "prepend", "push"})
_COMPARISONS = frozenset({"<", "<=", "<=>", "=="})
_OPERATORS = {
    "!=": "_unequal",
    "!~": "_unmatched",
    "%": "_filled",
    "&": "_common",
    "+": "_sum",
    "-": "_less",
    "<<": "_shifted",
    "|": "_either",
}


class DataCalls:
    """Mixin of ``Evaluation`` for calls that any object can answer."""

    def data_call(self, call, receiver, arguments, state) -> Value | None:
        if call.name in self.flows.project.replaced_methods:
            return UNKNOWN
        if call.name == "raw" and receiver.kind == "view":
            return text_result("html_safe", arguments.first(), [])
        if call.name in CLASS_LOOKUPS:
            self.class_name(call.node, receiver)
            return UNKNOWN
        if receiver.kind == "stdin":
            return self.standard_input()
        return self._part_call(call, receiver, arguments, state)

    def _part_call(self, call, receiver, arguments, state) -> Value | None:
        copied = copied_parameters(call.name, receiver)
        if copied is not None and call.block is None:
            return copied
        result = self.block_result(call, receiver, arguments, state)
        if result is None:
            result = self._looked_up(call, receiver, arguments, state)
        if result is None and call.name in _APPENDS:
            return self._appended(call, receiver, arguments.positional, state)
        return result or self._text_call(call.name, receiver, arguments)

    def _looked_up(self, call, receiver, arguments, state) -> Value | None:
        keys = [
            key_text(self.file, node) or value.literal
            for node, value in zip(call.positional, arguments.positional)
        ]
        found = lookup(call.name, receiver, keys)
        if found is None:
            return None
        if not all_taints(receiver):
            if call.name != "fetch":
                return None
            found = Value(known=receiver.known)
        elif len(keys) == 1 or keys[0] is not None:
            found = self.part(receiver, keys[0], arguments.first(), state)
        return self._or_default(call, found, arguments, state)

    def _or_default(self, call, found: Value, arguments, state) -> Value:
        """``fetch(key, default)`` or ``fetch(key) { default }``"""
        if call.name != "fetch":
            return found
        default = self.run_block(call, state, arguments.positional[:1]).value
        if len(arguments.positional) == 2:
            default = arguments.positional[1]
        return join([found, default]).plain() if all_taints(default) else found

    def _text_call(self, name: str, receiver: Value, arguments) -> Value | None:
        result = text_result(name, receiver, arguments.positional)
        if name in {"host", "hostname"} and receiver.place:
            return replace(result, place=f"{receiver.place}{HOST_OF}")
        if result is None or keeps_text(name):
            return result
        return result.plain()

    def _appended(self, call, receiver, values: list[Value], state) -> Value:
        """``sql << part`` changes the receiver itself."""
        before = call.name == "prepend"
        if receiver.kind == "list":
            given = list_of(values)
            added = extended(given, [receiver]) if before else extended(receiver, [given])
        else:
            added = concat([*values, receiver] if before else [receiver, *values])
        if call.receiver.type in {"identifier", "instance_variable"}:
            name = self.file.text(call.receiver)
            if name in state.values or name.startswith("@"):
                state.values[name] = replace(added, place=receiver.place)
        return added

    def operator_call(self, node, operator: str, left, right, state) -> Value:
        first, second = self.value(left, state), self.value(right, state)
        handler = _OPERATORS.get(operator)
        if handler == "_shifted":
            call = CallSyntax(node, operator, left)
            return self._appended(call, first, [second], state)
        if handler is not None:
            return getattr(self, handler)(first, second)
        when_true, when_false = checked(operator, first, [second])
        known = operator in _COMPARISONS or first.known and second.known
        return Value(known=known, when_true=when_true, when_false=when_false)

    def _unequal(self, first: Value, second: Value) -> Value:
        when_true, when_false = checked("==", first, [second])
        known = first.known and second.known
        return Value(known=known, when_true=when_false, when_false=when_true)

    def _unmatched(self, first: Value, second: Value) -> Value:
        return Value(known=True, when_false=checked("=~", first, [second])[0])

    def _filled(self, first: Value, second: Value) -> Value:
        listed = second.kind in {"hash", "list"}
        return formatted(first, second if listed else list_of([second]))

    def _sum(self, first: Value, second: Value) -> Value:
        return text_result("+", first, [second]) or UNKNOWN

    def _either(self, first: Value, second: Value) -> Value:
        return Value(all_taints(first) | all_taints(second), kind="list")

    def _common(self, first: Value, second: Value) -> Value:
        if all_taints(first) and all_taints(second):
            return self._less(first, second)
        return Value(known=True, kind="list")

    def _less(self, first: Value, second: Value) -> Value:
        return Value(all_taints(first), kind=first.kind)
