"""Work out what a condition proves about the local variables.

``ALLOWED.contains(x)`` leaves ``x`` equal to a text the program chose. Checks
that only resemble this prove nothing here: ``equalsIgnoreCase`` also accepts
other characters, and a regular expression may be too wide.

A proof is the key of a variable that holds fixed text, or a mark and the name of
a variable that was checked for one kind of sink (see ``value_checks``).
"""

from __future__ import annotations

from dataclasses import replace

from .value_checks import ValueChecks


class Narrowing:
    def __init__(self, analyzer, values) -> None:
        self._analyzer = analyzer
        self._values = values
        self._checks = ValueChecks(analyzer)

    def assume(self, condition, outcome: bool, state) -> None:
        """Record in ``state`` what ``condition`` having ``outcome`` proves."""
        self._add(self.proven(condition, outcome, state), state)

    def view(self, condition, outcome: bool, state):
        """``state`` as it is seen where ``condition`` has ``outcome``."""
        return self._view(self.proven(condition, outcome, state), state)

    def assume_case(self, subject, labels: list, state) -> None:
        self._add(self._proven_by_case(subject, labels, state), state)

    def case_view(self, subject, labels: list, state):
        """``state`` as it is seen after one of the ``case`` labels matched."""
        return self._view(self._proven_by_case(subject, labels, state), state)

    def operand_views(self, node, state) -> list[tuple] | None:
        """The operands of ``node`` with the state each of them runs in, if one
        of them decides whether another one runs."""
        if node.type == "ternary_expression":
            condition = node.child_by_field_name("condition")
            views = [
                (condition, state),
                (
                    node.child_by_field_name("consequence"),
                    self.view(condition, True, state),
                ),
                (
                    node.child_by_field_name("alternative"),
                    self.view(condition, False, state),
                ),
            ]
            return [(operand, view) for operand, view in views if operand is not None]
        if node.type != "binary_expression":
            return None
        operator = self._analyzer._binary_operator(node)
        if operator not in {"&&", "||"}:
            return None
        views = []
        for operand in self._operands(node, operator):
            views.append((operand, state))
            state = self.view(operand, operator == "&&", state)
        return views

    def proven(self, condition, outcome: bool, state) -> set:
        condition = self._analyzer._strip_parentheses(condition)
        if condition is None:
            return set()
        if condition.type == "unary_expression":
            return self._proven_by_negation(condition, outcome, state)
        if condition.type == "binary_expression":
            return self._proven_by_operator(condition, outcome, state)
        if condition.type != "method_invocation":
            return set()
        if self._analyzer._call_name(condition) == "startsWith":
            return self._checks.by_prefix(condition, outcome, state)
        return self._proven_by_call(condition, state) if outcome else set()

    def _add(self, proofs: set, state) -> None:
        keys = {proof for proof in proofs if isinstance(proof, int)}
        if keys:
            state.fixed_locals = state.fixed_locals | keys
            state.request_numbers = state.request_numbers - keys
        for mark, name in self._checks.complete(proofs - keys):
            setattr(state, mark, getattr(state, mark) | {name})

    def _view(self, proofs: set, state):
        if not proofs:
            return state
        view = replace(state)
        self._add(proofs, view)
        return view

    def _proven_by_negation(self, condition, outcome, state) -> set:
        if self._analyzer._binary_operator(condition) != "!":
            return set()
        operand = condition.child_by_field_name("operand")
        return self.proven(operand, not outcome, state)

    def _proven_by_operator(self, condition, outcome, state) -> set:
        operator = self._analyzer._binary_operator(condition)
        if operator in {"&&", "||"}:
            proofs = [
                self.proven(operand, outcome, state)
                for operand in self._operands(condition, operator)
            ]
            all_held = outcome == (operator == "&&")
            return set.union(*proofs) if all_held else set.intersection(*proofs)
        if operator not in {"==", "!="}:
            return set()
        left = condition.child_by_field_name("left")
        right = condition.child_by_field_name("right")
        equal = outcome == (operator == "==")
        for check, literal in ((left, right), (right, left)):
            if literal.type in {"true", "false"}:
                return self.proven(check, equal == (literal.type == "true"), state)
        return self._proven_equal(left, right, state) if equal else set()

    def _operands(self, node, operator: str) -> list:
        """``[a, b, c]`` for ``a && b && c``"""
        operands = []
        stack = [node]
        while stack:
            current = self._analyzer._strip_parentheses(stack.pop())
            if current.type == "binary_expression" and operator == (
                self._analyzer._binary_operator(current)
            ):
                stack += [
                    current.child_by_field_name("right"),
                    current.child_by_field_name("left"),
                ]
            else:
                operands.append(current)
        return operands

    def _proven_by_call(self, call, state) -> set:
        analyzer = self._analyzer
        method = analyzer._call_name(call)
        receiver = call.child_by_field_name("object")
        args = analyzer._call_args(call)
        if method == "equals" and len(args) == 2:
            if self._values.types.static_owner(call) == "Objects":
                return self._proven_equal(*args, state)
        if receiver is None or len(args) != 1:
            return set()
        if method == "equals":
            return self._proven_equal(receiver, args[0], state)
        if method == "equalsIgnoreCase":
            return self._same_host(receiver, args[0], state)
        if method in {"contains", "containsKey", "containsValue"}:
            if self._values.collections.holds(receiver):
                return self._subject(args[0]) | self._checks.by_host(args[0], state)
        return set()

    def _proven_equal(self, left, right, state) -> set:
        proofs = self._same_host(left, right, state)
        proofs |= self._checks.by_parent(left, right, state)
        for value, checked in ((left, right), (right, left)):
            if self._is_fixed_text(value, state):
                return proofs | self._subject(checked)
        return proofs

    def _is_fixed_text(self, node, state) -> bool:
        facts = self._analyzer._expr_facts(node, state)
        return facts.fixed and not facts.request_number

    def _same_host(self, left, right, state) -> set:
        """The names of hosts are the same in upper and lower case."""
        for text, host in ((left, right), (right, left)):
            if self._is_fixed_text(text, state):
                return self._checks.by_host(host, state)
        return set()

    def _proven_by_case(self, subject, labels, state) -> set:
        keys = self._subject(subject)
        if not keys or not labels:
            return set()
        facts = self._analyzer._expr_facts
        for label in labels:
            values = label.named_children
            if not values or any(child.type == "default" for child in label.children):
                return set()
            if not all(facts(value, state).fixed for value in values):
                return set()
        return keys

    def _subject(self, node) -> set:
        """The checked local. It must be a ``String``, because only then is
        ``equals`` known to compare the text, and flow must see every write."""
        node = self._analyzer._strip_parentheses(node)
        if node is None or node.type != "identifier":
            return set()
        binding = self._values.bindings.binding(node)
        if binding is None or not self._values.can_prove(binding):
            return set()
        return {binding.key} if self._values.is_string(binding) else set()
