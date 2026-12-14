"""Decide which Java operators and literals can only yield fixed text."""

from __future__ import annotations

import re

from .value_facts import FIXED, JavaTaint, only_if_fixed

_LITERALS = frozenset(
    {
        "binary_integer_literal",
        "character_literal",
        "decimal_floating_point_literal",
        "decimal_integer_literal",
        "false",
        "hex_floating_point_literal",
        "hex_integer_literal",
        "null_literal",
        "octal_integer_literal",
        "string_literal",
        "true",
    }
)
_PATTERNS = frozenset({"pattern", "record_pattern", "type_pattern"})
_OPEN_HOST = re.compile(r"//[^/?#]*$")


def number_picks_host(prefix: str, facts: JavaTaint) -> bool:
    """``"http://" + number`` can be any address: 2130706433 is 127.0.0.1."""
    return facts.request_number and _OPEN_HOST.search(prefix) is not None


class ExpressionFacts:
    def __init__(self, analyzer, values) -> None:
        self._analyzer = analyzer
        self._values = values
        self.handlers = {
            "assignment_expression": self.assignment,
            "binary_expression": self.binary,
            "cast_expression": self.cast,
            "field_access": self.member,
            "instanceof_expression": lambda node, state: FIXED,
            "object_creation_expression": self.creation,
            "switch_expression": self.switch,
            "ternary_expression": self.ternary,
            "unary_expression": self.number,
            "update_expression": self.updated_number,
            **dict.fromkeys(_LITERALS, self.literal),
        }

    def literal(self, node, state) -> JavaTaint | None:
        interpolated = any(
            child.type == "string_interpolation" for child in node.named_children
        )
        return None if interpolated else FIXED

    def number(self, node, state) -> JavaTaint:
        return JavaTaint.number_from(self._values.all_facts(node.named_children, state))

    def updated_number(self, node, state) -> JavaTaint | None:
        facts = self._values.facts_of(node.named_children[0], state)
        return facts if facts.fixed else None

    def binary(self, node, state) -> JavaTaint:
        analyzer = self._analyzer
        if analyzer._is_concat(node):
            return self._concatenation(analyzer._concat_operands(node), state)
        operands = []
        stack = [node]
        while stack:
            current = analyzer._strip_parentheses(stack.pop())
            if current.type == "binary_expression" and not analyzer._is_concat(current):
                stack += [
                    current.child_by_field_name(side) for side in ("right", "left")
                ]
            else:
                operands.append(current)
        return JavaTaint.number_from(self._values.all_facts(operands, state))

    def _concatenation(self, operands, state) -> JavaTaint:
        facts = self._values.all_facts(operands, state)
        combined = JavaTaint.combine_text(facts)
        if not combined.request_number:
            return combined
        prefix = ""
        for operand, operand_facts in zip(operands, facts):
            if number_picks_host(prefix, operand_facts):
                return JavaTaint(tainted=True)
            constant = self._analyzer._eval_constant(operand, state)
            prefix += constant if isinstance(constant, str) else "x"
        return combined

    def assignment(self, node, state) -> JavaTaint | None:
        operator = self._analyzer._binary_operator(node)
        if operator == "=":
            return self._values.facts_of(node.child_by_field_name("right"), state)
        target = node.child_by_field_name("left")
        binding = None
        if target.type == "identifier":
            binding = self._values.bindings.binding(target)
        elif target.type == "field_access":
            binding = self._values.bindings.member(target)
        if binding and self._values.has_fixed_type(binding, search_project=False):
            return self.number(node, state)
        facts = self._concatenation(self._analyzer._concat_operands(node), state)
        if facts.fixed and not (binding and self._values.is_string(binding)):
            # ``c += number`` turns a ``char`` into any other character.
            return facts.as_free_text()
        return facts

    def cast(self, node, state) -> JavaTaint:
        raw = self._analyzer._text(node.child_by_field_name("type"))
        facts = self._values.facts_of(node.child_by_field_name("value"), state)
        if raw in {"char", "Character"}:
            return facts.as_free_text()
        if self._values.types.is_scalar(raw):
            return JavaTaint.number_from([facts])
        return facts

    def ternary(self, node, state) -> JavaTaint:
        """``a ? x : b ? y : z`` is one of ``x``, ``y`` and ``z``. A constant
        condition rules results out, but may be out of date, so the result is
        only fixed if all of them are."""
        results = []
        likely = []
        decided = False
        while node is not None and node.type == "ternary_expression":
            condition = node.child_by_field_name("condition")
            view = self._values.narrowing.view(condition, state, outcome=True)
            results.append(
                self._values.facts_of(node.child_by_field_name("consequence"), view)
            )
            selected = self._analyzer._eval_condition(condition, state)
            if not decided and selected is not False:
                likely.append(results[-1])
            decided = decided or selected is True
            state = self._values.narrowing.view(condition, state, outcome=False)
            node = self._analyzer._strip_parentheses(
                node.child_by_field_name("alternative")
            )
        results.append(self._values.facts_of(node, state))
        if not decided:
            likely.append(results[-1])
        facts = JavaTaint.combine_text(results)
        return facts if facts.fixed else JavaTaint.combine(likely)

    def member(self, node, state) -> JavaTaint | None:
        analyzer = self._analyzer
        binding = self._values.bindings.member(node)
        facts = None if binding is None else self._values.binding_facts(binding, state)
        if facts is not None:
            return facts
        owner = node.child_by_field_name("object")
        if analyzer._text(node.child_by_field_name("field")) == "length":
            array = (
                self._values.bindings.binding(owner)
                if owner.type == "identifier"
                else None
            )
            if array is not None and array.is_array:
                return FIXED
        if self._values.types.is_scalar(self._values.types.named_type(owner)):
            return FIXED
        is_constant = self._values.types.is_enum_constant(
            node, search_project=state.search_project
        )
        return FIXED if is_constant else None

    def creation(self, node, state) -> JavaTaint | None:
        analyzer = self._analyzer
        raw = analyzer._text(node.child_by_field_name("type"))
        is_number = self._values.types.is_scalar(raw)
        if not is_number and self._values.types.known_type(raw) != "String":
            return None
        if any(child.type == "class_body" for child in node.named_children):
            return None
        facts = self._values.all_facts(analyzer._object_creation_args(node), state)
        if is_number:
            return JavaTaint.number_from(facts)
        return only_if_fixed(JavaTaint.combine_text(facts))

    def switch(self, node, state) -> JavaTaint | None:
        """A ``switch`` used as a value is one of its results."""
        results = []
        subject = node.child_by_field_name("condition")
        rules = node.child_by_field_name("body").named_children
        if any(rule.type == "switch_block_statement_group" for rule in rules):
            return self._fixed_yields(node, state)
        for rule in rules:
            if rule.type != "switch_rule":
                continue
            labels = self._analyzer._switch_labels(rule)
            if self._has_pattern(labels):
                return None
            view = self._values.narrowing.case_view(subject, labels, state)
            results += self._rule_results(rule.named_children[-1], view)
        return JavaTaint.combine_text(results)

    @staticmethod
    def _has_pattern(labels) -> bool:
        return any(
            value.type in _PATTERNS
            for label in labels
            for value in label.named_children
        )

    def _rule_results(self, result, state) -> list[JavaTaint]:
        if result.type == "throw_statement":
            return []
        if result.type == "expression_statement":
            return [self._values.facts_of(result.named_children[0], state)]
        facts = self._fixed_yields(result, state)
        return [facts or self._analyzer._combined_facts(result, state)]

    def _fixed_yields(self, node, state) -> JavaTaint | None:
        """Statements inside a value are not followed, so a block counts only if
        everything it yields is fixed as it stands."""
        results = [
            self._values.facts_of(child.named_children[0], state)
            for child in self._analyzer._iter_nodes(node)
            if child.type == "yield_statement"
        ]
        return only_if_fixed(JavaTaint.combine_text(results))
