"""Values of Ruby literals."""

from __future__ import annotations

from .checks import pattern_value
from .syntax import key_text
from .text_calls import list_of
from .values import (
    KNOWN,
    NIL,
    UNKNOWN,
    Received,
    Taint,
    Value,
    all_taints,
    concat,
    literal,
)

_TRUE = Value(known=True, truthy=True)
_FALSE = Value(known=True, truthy=False)
_ESCAPES = {"n": "\n", "t": "\t", "s": " ", "0": "\0x", "r": "\r", "e": "\x1b"}
REQUEST_OBJECTS = frozenset({"cookies", "params", "request"})


def request_object(name: str) -> Value:
    return Value(
        frozenset({Taint(Received(name))}),
        known=True,
        kind=name,
        place=name if name == "params" else "",
    )


class Literals:
    """Mixin of ``Evaluation`` for text, numbers and collections."""

    def _number(self, node, state) -> Value:
        return literal(self.file.text(node), "number")

    def _true(self, node, state) -> Value:
        return _TRUE

    def _false(self, node, state) -> Value:
        return _FALSE

    def _nil(self, node, state) -> Value:
        return NIL

    def _symbol(self, node, state) -> Value:
        return literal(self.file.text(node).removeprefix(":"), "symbol")

    def _escape(self, node, state) -> Value:
        text = self.file.text(node)[1:]
        return literal(_ESCAPES.get(text[:1], text))

    def _text(self, node, state) -> Value:
        return literal(self.file.text(node))

    def _string(self, node, state) -> Value:
        return concat(self.value(child, state) for child in node.named_children)

    def _heredoc(self, node, state) -> Value:
        body = self.file.heredocs.get(node.id)
        if body is None:
            return UNKNOWN
        parts = [child for child in body.named_children if child.type != "heredoc_end"]
        return concat(self.value(child, state) for child in parts)

    def _regex(self, node, state) -> Value:
        flags = self.file.text(node).rpartition("/")[2]
        parts = []
        for child in node.named_children:
            if child.type == "interpolation":
                part = self.value(child, state)
                if part.literal is None:
                    return Value(known=True, kind=f"regex:{flags}", taints=part.taints)
                parts.append(part.literal)
            else:
                parts.append(self.file.text(child))
        return pattern_value("".join(parts), flags if flags.isalpha() else "")

    def _list(self, node, state) -> Value:
        items = []
        for child in node.named_children:
            if child.type in {"splat_argument", "comment"}:
                self.value(child, state)
                if child.type == "splat_argument":
                    items = None
                    break
            else:
                items.append(self.value(child, state))
        if items is not None:
            return list_of(items)
        values = [self.value(child, state) for child in node.named_children]
        taints = frozenset().union(*(all_taints(value) for value in values))
        known = all(value.known for value in values)
        first = node.named_children[0].type != "splat_argument"
        head = values[0] if first else None
        return Value(taints, known=known, truthy=True, kind="list", head=head)

    def _splat(self, node, state) -> Value:
        child = node.named_children[0] if node.named_children else None
        if child is None:
            return state.values.get(self.file.text(node), UNKNOWN)
        return self.value(child, state)

    def _hash(self, node, state) -> Value:
        fields, rest = {}, []
        for child in node.named_children:
            if child.type != "pair":
                rest.append(self.value(child, state))
                continue
            key = key_text(self.file, child.child_by_field_name("key"))
            value = self._pair(child, state)
            if key is None:
                rest.append(self.value(child.child_by_field_name("key"), state))
                rest.append(value)
            else:
                fields[key] = value
        values = [*fields.values(), *rest]
        return Value(
            taints=frozenset().union(*(all_taints(value) for value in values)),
            known=all(value.known for value in values),
            truthy=True,
            kind="hash",
            fields=None if rest else tuple(fields.items()),
        )

    def _range(self, node, state) -> Value:
        for child in node.named_children:
            self.value(child, state)
        return KNOWN

    def _interpolation(self, node, state) -> Value:
        return self._sequence(node, state)
