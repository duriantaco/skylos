"""Follow values through the ``switch`` statements of a Java method."""

from __future__ import annotations

from dataclasses import dataclass

from .path_walk import PathWalk, Target
from .value_facts import ValueSnapshot


@dataclass(frozen=True)
class _Case:
    labels: list
    statements: list
    falls_through: bool


class SwitchFlow:
    def __init__(self, walk: PathWalk) -> None:
        self._walk = walk

    def switch(self, node, state, *, collect: bool) -> None:
        subject = node.child_by_field_name("condition")
        cases = self._cases(node.child_by_field_name("body"))
        target = Target(self._walk.take_label(), "switch")
        self._walk.evaluate(subject, state, collect=collect)
        selected = self._selected_case(subject, cases, state)
        self._walk.targets.append(target)
        exits = []
        is_known = selected is not None and self._walk.repeat(
            lambda: exits.extend(
                self._run_selected(subject, cases, selected, state, collect)
            )
        )
        if not is_known:
            exits = self._run_cases(subject, cases, state, collect=collect)
        self._walk.targets.pop()
        state.exited = True
        self._walk.go_on(state, exits + target.breaks)

    def _cases(self, body) -> list[_Case]:
        cases = []
        for node in body.named_children:
            if node.type not in {"switch_rule", "switch_block_statement_group"}:
                continue
            labels = self._walk.analyzer._switch_labels(node)
            statements = [
                child for child in node.named_children if child.type != "switch_label"
            ]
            cases.append(_Case(labels, statements, node.type != "switch_rule"))
        return cases

    def _run_cases(
        self, subject, cases, state, *, collect: bool
    ) -> list[ValueSnapshot]:
        entry = state.copy()
        branches = []
        exits = []
        fallen = []
        for case in cases:
            branch = entry.copy()
            self._walk.values.narrowing.assume_case(subject, case.labels, branch)
            self._walk.go_on(branch, fallen)
            for statement in case.statements:
                self._walk.process(statement, branch, collect=collect)
            ends = [] if branch.exited else [ValueSnapshot.of(branch)]
            fallen = ends if case.falls_through else []
            exits += [] if case.falls_through else ends
            branches.append(branch)
        if not any(self._is_default(label) for case in cases for label in case.labels):
            exits.append(ValueSnapshot.of(entry))
            branches.append(entry)
        merged = branches[0]
        for branch in branches[1:]:
            merged = merged.merged_with(branch)
        state.merge_from(merged, merged)
        return exits + fallen

    def _run_selected(self, subject, cases, selected, state, collect) -> list:
        """Run the case of a constant, with the other cases as doubtful ones."""
        doubtful = state.copy()
        doubtful.doubtful = True
        exits = self._run_cases(subject, cases, doubtful, collect=False)
        for case in cases[selected:]:
            for statement in case.statements:
                self._walk.process(statement, state, collect=collect)
            if state.exited or not case.falls_through:
                break
        return exits if state.exited else [*exits, ValueSnapshot.of(state)]

    def _selected_case(self, subject, cases, state) -> int | None:
        analyzer = self._walk.analyzer
        value = analyzer._eval_constant(subject, state)
        default = None
        if value is None:
            return None
        labels = [
            (index, label) for index, case in enumerate(cases) for label in case.labels
        ]
        for index, label in labels:
            if self._is_default(label):
                default = index
            for constant in label.named_children:
                if analyzer._eval_constant(constant, state) == value:
                    return index
        return default

    @staticmethod
    def _is_default(label) -> bool:
        return any(child.type == "default" for child in label.children)
