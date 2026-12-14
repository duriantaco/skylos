"""Learn from ``check(x);``, a project method that throws for a bad value."""

from __future__ import annotations

from .members import modifiers


class CheckMethods:
    def __init__(self, analyzer) -> None:
        self._analyzer = analyzer
        self._known: dict[tuple[int, int], frozenset[str]] = {}

    def apply(self, call, state) -> None:
        """Record in ``state`` what the end of ``call`` proves about its arguments."""
        analyzer = self._analyzer
        if analyzer.summarizing or call.parent.type != "expression_statement":
            return
        args = analyzer._call_args(call)
        positions = [
            index
            for index, arg in enumerate(args)
            if arg.type == "identifier" and analyzer._expr_facts(arg, state).tainted
        ]
        if not positions:
            return
        owner, method = analyzer.helper_sinks.target(call, positions, state)
        if method is None:
            return
        for position in positions:
            proofs = owner.checks.proven(method, position)
            analyzer.values.narrowing.hand_over(proofs, args[position], state)

    def proven(self, method, position: int) -> frozenset[str]:
        """What holds for the parameter whenever ``method`` returns."""
        key = (method.id, position)
        if key not in self._known:
            self._known[key] = self._proven(method, position)
        return self._known[key]

    def _proven(self, method, position: int) -> frozenset[str]:
        analyzer = self._analyzer
        parameter = analyzer._formal_parameters(method)[position]
        name_node = parameter.child_by_field_name("name")
        bindings = analyzer.values.bindings
        binding = bindings.binding(name_node) if name_node is not None else None
        if binding is None or bindings.is_assigned(binding):
            return frozenset()
        if self._can_be_replaced(method):
            return frozenset()
        state = analyzer._initial_state(method)
        state.tainted_vars.add(binding.name)
        proofs: set[str] = set()
        for statement in method.child_by_field_name("body").named_children:
            if self._only_throws(statement):
                condition = statement.child_by_field_name("condition")
                proofs |= analyzer.values.narrowing.about(
                    binding, condition, state, outcome=False
                )
            if self._has(statement, "return_statement"):
                break
        return frozenset(proofs)

    def _only_throws(self, statement) -> bool:
        if statement.type != "if_statement":
            return False
        last = statement.child_by_field_name("consequence")
        if self._has(last, "return_statement"):
            return False
        if last.type == "block" and last.named_children:
            last = last.named_children[-1]
        return last.type == "throw_statement"

    def _has(self, node, type_name: str) -> bool:
        return bool(self._analyzer._children_of_type(node, type_name))

    def _can_be_replaced(self, method) -> bool:
        """Whether a class of this file overrides ``method``, or one is meant to:
        ``method`` is the default of an interface."""
        if {"private", "static", "final"} & modifiers(method):
            return False
        analyzer = self._analyzer
        if analyzer._enclosing_class(method) is None:
            return True
        owner = analyzer._class_name_for_node(method)
        parents = [
            node.child_by_field_name("superclass")
            for node in analyzer._declarations("class_declaration")
        ]
        return any(
            parent is not None and analyzer._text(parent).split()[-1] == owner
            for parent in parents
        )
