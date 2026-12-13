"""How statements, operators and macros move, combine and check Rust values."""

from __future__ import annotations

from dataclasses import replace

from ._security_bindings import (
    FIXED,
    FIXED_ITEMS,
    NUMBER,
    STRING,
    STRING_KINDS,
    UNKNOWN,
    Value,
    joined,
    merged,
)
from .value_calls import CallValues
from .value_facts import (
    INJECTION_RULES,
    allowed,
    appended,
    computed,
    fixed,
    fixed_collection,
    number,
    one_of,
    proven,
    released,
    truth,
)
from .value_guards import literal_pattern, proven_names, subject
from .value_macros import PANICS, MacroValues
from .value_types import (
    constant_item,
    declared_number,
    is_container_type,
    is_numeric_type,
)

_COMMENTS = frozenset({"line_comment", "block_comment"})
_COMPARISONS = frozenset({"==", "!=", "<", "<=", ">", ">=", "&&", "||"})
_FIXED = frozenset({FIXED, FIXED_ITEMS})
_TEXTS = frozenset({"raw_string_literal", "string_literal"})
_PLACES = frozenset(
    {
        "call_expression",
        "field_expression",
        "index_expression",
        "parenthesized_expression",
        "unary_expression",
    }
)
_EXITS = frozenset(
    {
        "anyhow::bail",
        "color_eyre::eyre::bail",
        "eyre::bail",
        "std::panic",
        "std::process::abort",
        "std::process::exit",
        "std::unreachable",
    }
)
# A value a loop body changes reaches earlier lines on the next pass. Inner
# loops get fewer passes, which bounds the work of nested loops.
_LOOP_PASSES = (3, 2)


def _children(node):
    return [child for child in node.named_children if child.type not in _COMMENTS]


def _is_dereference(node):
    return node.type == "unary_expression" and node.children[0].type == "*"


def _place(node):
    """The place an assignment writes to: ``x`` in ``(x) = ..`` and ``*x = ..``."""
    while node is not None and node.type == "parenthesized_expression":
        node = _children(node)[0]
    if node is None or not _is_dereference(node):
        return node
    target = _children(node)[-1]
    return target if target.type == "identifier" else node


def _has_label(node):
    return any(child.type in {"label", "lifetime"} for child in node.named_children)


def _changed(before, after):
    """``after`` can carry text that ``before`` could not."""
    if after.sources - before.sources:
        return True
    return bool(after.sources) and not before.cleared <= after.cleared


def _carries_text(before, after):
    return any(
        _changed(frame.get(name, UNKNOWN), value)
        for frame, later in zip(before.frames, after.frames)
        for name, value in later.items()
    )


def _assign_variable(name, value, state):
    if state.get(name).kind == NUMBER:
        value = number(value)
    if (value.kind or "").startswith("rust_fixed_bytes_"):
        value = replace(value, kind=None)
    state.assign(name, value)


class ValueFlow(CallValues, MacroValues):
    """The value model of ``_SecurityFlow``; it supplies ``expression``."""

    def bind_constants(self, items, state):
        for name, item in items.items():
            if state.get(name).kind == "local_constant":
                value = constant_item(item, state)
                text = self.field(item, "value")
                if value.kind == FIXED and text is not None and text.type in _TEXTS:
                    value = self.expression(text, state)
                state.bind(name, value)

    def rebind(self, node, value, state):
        if node is not None and node.type == "identifier":
            state.assign(self.text(node), value)

    def absorb(self, inner, state):
        """A closure or async block can run later and change what it captured."""
        for index, frame in enumerate(state.frames):
            for name, value in frame.items():
                after = inner.frames[index].get(name, UNKNOWN)
                if after is not value and after != value and proven(value):
                    frame[name] = merged((value, after))

    def narrow(self, condition, truth_value, state):
        for name in proven_names(self, condition, truth_value, state):
            self.settle(name, state)

    @staticmethod
    def settle(name, state):
        """Other types can have an equality that ignores part of the value."""
        value = state.get(name)
        if value.kind in STRING_KINDS | {None, FIXED, NUMBER}:
            state.assign(name, allowed(value))

    def narrow_arm(self, subject_node, pattern, state):
        """Inside a match arm for literals, the subject is one of them."""
        if self.text(pattern) in {"true", "false"}:
            self.narrow(subject_node, self.text(pattern) == "true", state)
        if literal_pattern(pattern):
            name = subject(self, subject_node)
            if name is not None:
                self.settle(name, state)
        guard = self.field(pattern, "condition")
        self.expression(guard, state)
        self.narrow(guard, True, state)

    def literal(self, node):
        if node.type == "char_literal":
            return Value(kind=STRING, literal=self.text(node)[1:-1])
        return Value(kind=NUMBER)

    def operation(self, node, state):
        """A binary operator applied to its two sides."""
        operator = self.text(self.field(node, "operator"))
        values = [
            self.expression(self.field(node, side), state) for side in ("left", "right")
        ]
        if operator in _COMPARISONS:
            return truth(values)
        kinds = {value.kind for value in values}
        if NUMBER in kinds and kinds <= {NUMBER, FIXED}:
            return number(joined(values))
        if operator == "+" and values[0].kind in STRING_KINDS and not values[0].items:
            return appended(values[0], values[1:])
        return self.unmodelled(values)

    @staticmethod
    def unmodelled(values):
        return replace(
            computed(joined(values), values),
            kind=None,
            api=None,
            literal=None,
            canonical=False,
            contained=False,
            server_path=False,
        )

    def unary_value(self, node, state):
        """``*value`` and ``-value``."""
        value = self.expression(_children(node)[-1], state)
        if value.kind in STRING_KINDS | _FIXED | {NUMBER}:
            return value
        return self.unmodelled([value])

    def cast(self, node, state):
        value = self.expression(self.field(node, "value"), state)
        if is_numeric_type(self.field(node, "type"), state):
            return number(replace(value, kind=None))
        return self.unmodelled([value])

    def tuple_value(self, node, state):
        values = [self.expression(child, state) for child in _children(node)]
        if values and all(fixed(value) for value in values):
            return one_of(values)
        return self.unmodelled(values)

    @staticmethod
    def loop_item(value):
        """One item of what a ``for`` loop runs over."""
        if fixed(value):
            return one_of([value])
        kind = "path_component" if value.kind == "path_components" else None
        return replace(value, kind=kind, api=None, canonical=False, contained=False)

    def assign_value(self, left, value, state):
        left = _place(left)
        if left is None:
            return
        if left.type == "identifier":
            _assign_variable(self.text(left), value, state)
        elif left.type in {"tuple_expression", "array_expression"}:
            kind = FIXED if fixed(value) else None
            part = replace(value, kind=kind, literal=None, items=())
            for child in _children(left):
                self.assign_value(child, part, state)
        else:
            self.change_part(left, value, state)
            self.expression(left, state)
            self.assign_request_url(left, value, state)

    def change_part(self, node, value, state):
        """``text[0] = value`` and ``*map.entry(key).or_insert(..) = value``."""
        while node.type in _PLACES and node.named_children:
            node = _children(node)[0]
        old = state.get(self.text(node)) if node.type == "identifier" else UNKNOWN
        if proven(old):
            self.rebind(node, released(old, value), state)

    def compound_assignment(self, node, state):
        value = self.expression(self.field(node, "right"), state)
        left = self.field(node, "left")
        if _is_dereference(left):
            left = _children(left)[-1]
        if left.type != "identifier":
            self.change_part(left, value, state)
            return UNKNOWN
        old = state.get(self.text(left))
        if old.kind == NUMBER:
            self.rebind(left, number(joined((old, value))), state)
        elif old.kind in STRING_KINDS:
            self.rebind(left, appended(old, [value]), state)
        elif proven(old):
            self.rebind(left, released(old, value), state)
        return UNKNOWN

    def declared_value(self, value, type_node, state):
        """``value`` after it was given an explicit type."""
        prefix = declared_number(type_node, state)
        if prefix is not None:
            return number(value, prefix)
        if self.text(type_node) == "bool" and not any(
            "bool" in frame for frame in state.frames
        ):
            return replace(value, cleared=value.cleared | INJECTION_RULES)
        kept = is_container_type(type_node, state)
        return value if kept or value.kind not in _FIXED else released(value)

    def jumps(self, node, state):
        """``break`` and ``continue`` end the current path through a loop."""
        if not self.loop_exits or _has_label(node):
            return False
        self.loop_exits[-1].append(state.copy())
        return True

    def never_returns(self, node, state):
        if node.type == "macro_invocation":
            path = self.text(self.field(node, "macro"))
            if any(self.standard_macro(node, name, state) for name in PANICS):
                return True
            return state.resolve(path) in _EXITS
        if node.type != "call_expression":
            return False
        return state.resolve(self.text(self.field(node, "function"))) in _EXITS

    def loop(self, node, state):
        depth = len(self.loop_exits)
        passes = _LOOP_PASSES[depth] if depth < len(_LOOP_PASSES) else 1
        for _ in range(passes):
            entry, body = state.copy(), state.copy()
            self.loop_exits.append([])
            try:
                continuing = self.loop_pass(node, body)
            finally:
                exits = self.loop_exits.pop()
            if continuing is None:
                return
            if continuing:
                exits.append(body)
            state.merge([entry, *exits])
            if not _carries_text(entry, state):
                return
