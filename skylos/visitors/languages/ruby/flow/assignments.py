"""Assignments of Ruby variables, elements and lists."""

from __future__ import annotations

from dataclasses import replace

from .syntax import key_text
from .values import (
    NIL,
    UNKNOWN,
    Value,
    all_taints,
    concat,
    element,
    join,
)

_VARIABLES = frozenset({"identifier", "instance_variable"})
_LISTS = frozenset(
    {"destructured_left_assignment", "destructured_parameter", "left_assignment_list"}
)


class Assignments:
    """Mixin of ``Evaluation`` that keeps ``state`` in step with the program."""

    def _assignment(self, node, state) -> Value:
        value = self.value(node.child_by_field_name("right"), state)
        if state.live:
            self.assign(node.child_by_field_name("left"), value, state)
        return value

    def _operator_assignment(self, node, state) -> Value:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        operator = self.file.text(node.child_by_field_name("operator"))
        old = self._current(left, state)
        if operator in {"||=", "&&="}:
            return self._assign_when(left, right, operator == "||=", old, state)
        new = self.value(right, state)
        value = concat([old, new]) if operator == "+=" else UNKNOWN
        if state.live:
            self.assign(left, value, state)
        return value

    def _current(self, left, state) -> Value:
        if left.type == "identifier":
            return state.values.get(self.file.text(left), NIL)
        return self.value(left, state)

    def _assign_when(self, left, right, missing: bool, old: Value, state) -> Value:
        keeps = old.truthy if missing else None if old.truthy is None else not old.truthy
        if keeps is True:
            return old
        changed = state.copy()
        new = self.value(right, changed)
        if changed.live:
            self.assign(left, new, changed)
        if keeps is False:
            state.become([changed])
            return new
        state.become([state.copy(), changed])
        return join([old, new]).plain()

    def assign(self, target, value: Value, state) -> None:
        """Store ``value`` in the variable, element or list ``target``."""
        if target is None:
            return
        if target.type in _VARIABLES:
            self.store(self.file.text(target), value, target, state)
        elif target.type in _LISTS:
            self._assign_each(target, value, state)
        elif target.type == "element_reference":
            self._assign_element(target, value, state)
        elif target.type == "rest_assignment" and target.named_children:
            rest = Value(all_taints(value), known=value.known)
            self.assign(target.named_children[0], rest, state)

    def store(self, name: str, value: Value, node, state) -> None:
        place = value.place or f"{name}~{node.start_byte}"
        state.values[name] = replace(value, place=place)

    def _assign_each(self, target, value: Value, state) -> None:
        for position, child in enumerate(target.named_children):
            key = str(position) if value.items is not None else None
            self.assign(child, element(value, key), state)

    def _assign_element(self, target, value: Value, state) -> None:
        owner = target.child_by_field_name("object")
        keys = [child for child in target.named_children if child != owner]
        receiver = self.value(owner, state)
        key = key_text(self.file, keys[0]) if len(keys) == 1 else None
        if receiver.place and key is not None:
            place = f"{receiver.place}[{key}]"
            state.values[place] = replace(value, place=f"{place}~{target.start_byte}")
        self.add_to(owner, receiver, value, key, state)

    def add_to(self, owner, receiver: Value, value: Value, key, state) -> None:
        """Data stored inside a collection is data of the collection."""
        if owner.type not in _VARIABLES:
            return
        name = self.file.text(owner)
        if name not in state.values and owner.type == "identifier":
            return
        fields = receiver.fields
        if fields is not None and key is not None:
            kept = tuple(entry for entry in fields if entry[0] != key)
            fields = (*kept, (key, value.plain()))
        else:
            fields = None
        state.values[name] = replace(
            receiver,
            taints=receiver.taints | all_taints(value),
            known=receiver.known and value.known,
            literal=None,
            fields=fields,
            items=None,
        )
