"""Variables, constants and reads of one element."""

from __future__ import annotations

from .checks import is_pattern, limits_characters
from .syntax import key_text
from .values import (
    EVERY_RULE,
    UNKNOWN,
    Value,
    all_taints,
    clear,
    element,
    request_data,
)

COMMAND_LINE = "ARGV/STDIN"


class Variables:
    """Mixin of ``Evaluation`` for names and element reads."""

    def _pair(self, node, state) -> Value:
        value = node.child_by_field_name("value")
        if value is not None:
            return self.value(value, state)
        name = self.file.text(node.child_by_field_name("key"))
        return self.variable(name, state)

    def _identifier(self, node, state) -> Value:
        name = self.file.text(node)
        if name in state.values:
            return state.values[name]
        return self.call_without_arguments(node, name, state)

    def variable(self, name: str, state) -> Value:
        found = state.values.get(name)
        return UNKNOWN if found is None else found

    def _instance_variable(self, node, state) -> Value:
        return self.instance_variable(self.file.text(node), state)

    def _global(self, node, state) -> Value:
        name = self.file.text(node)
        if name == "$stdin" and not self.flows.replaces_global(self.file, name):
            return Value(known=True, kind="stdin")
        return UNKNOWN

    def _constant(self, node, state) -> Value:
        spelling = self.file.constant(node)
        if not spelling:
            return self._other(node, state)
        return self.flows.constant(spelling, self.unit.owner)

    def _element(self, node, state) -> Value:
        target = node.child_by_field_name("object")
        receiver = self.value(target, state)
        keys = [child for child in node.named_children if child != target]
        arguments = [self.value(key, state) for key in keys]
        if receiver.kind == "dataset" and arguments:
            self.sql(node, arguments[0])
            return Value(kind="dataset")
        if receiver.kind == "cookies":
            return Value(receiver.taints, known=True)
        return self._read(receiver, keys, arguments, state)

    def _read(self, receiver: Value, keys, arguments, state) -> Value:
        if len(keys) != 1 or keys[0].type == "range":
            return element(receiver, None)
        if is_pattern(arguments[0]):
            return self._matched_part(receiver, arguments[0])
        return self.part(receiver, key_text(self.file, keys[0]), arguments[0], state)

    def _matched_part(self, receiver: Value, pattern: Value) -> Value:
        if pattern.literal is None or limits_characters(pattern.literal):
            return clear(receiver, {EVERY_RULE}).plain()
        return receiver.plain()

    def part(self, receiver: Value, key: str | None, index: Value, state) -> Value:
        """``receiver[key]``, with what was proven about it at this point."""
        if index.taints and not all_taints(receiver):
            return Value(known=receiver.known)
        if key is None and index.literal is not None:
            key = index.literal
        found = element(receiver, key)
        if not found.place:
            return found
        return state.values.setdefault(found.place, found)

    def standard_input(self) -> Value:
        return request_data(COMMAND_LINE)
