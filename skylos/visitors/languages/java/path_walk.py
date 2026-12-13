"""What the parts of the control flow analysis share while they walk a method."""

from __future__ import annotations

from dataclasses import dataclass, field

from .stored_values import CHANGING_METHODS
from .value_facts import ValueSnapshot

# How many of the statements that are walked twice may be nested.
_MAX_REPEATS = 2


@dataclass
class Target:
    """A statement that ``break`` can leave or ``continue`` can restart."""

    label: str
    kind: str
    breaks: list[ValueSnapshot] = field(default_factory=list)
    continues: list[ValueSnapshot] = field(default_factory=list)

    def accepts(self, label: str, *, is_break: bool) -> bool:
        if label:
            return label == self.label
        return self.kind == "loop" or (is_break and self.kind == "switch")


class PathWalk:
    def __init__(self, analyzer, values) -> None:
        self.analyzer = analyzer
        self.values = values
        self.targets: list[Target] = []
        self.open_tries: list[list[ValueSnapshot]] = []
        self.label = ""
        # Inside a run that only looks for the facts at the head of a loop.
        self.in_trial = False
        self._repeats = 0

    def process(self, statement, state, *, collect: bool) -> None:
        self.analyzer._process_statement(statement, state, collect_findings=collect)

    def evaluate(self, expression, state, *, collect: bool) -> None:
        self.analyzer._scan_expression_effects(
            expression, state, collect_findings=collect
        )
        self.analyzer._apply_embedded_writes(expression, state)

    def repeat(self, walk) -> bool:
        """Run ``walk``, the second walk of a statement, unless it is nested in
        too many others. Returns whether it ran."""
        if self._repeats == _MAX_REPEATS:
            return False
        self._repeats += 1
        walk()
        self._repeats -= 1
        return True

    def take_label(self) -> str:
        label, self.label = self.label, ""
        return label

    def record(self, state) -> None:
        """An exception may leave an open ``try`` with the current values."""
        for points in self.open_tries:
            points[0] = ValueSnapshot.join([points[0], ValueSnapshot.of(state)])

    @staticmethod
    def go_on(state, points: list[ValueSnapshot]) -> None:
        """Go on from the end of ``state``, if reachable, or from ``points``."""
        if not state.exited:
            points = [ValueSnapshot.of(state), *points]
        state.exited = not points
        if points:
            ValueSnapshot.join(points).restore(state)


def written_name(analyzer, node):
    """The variable whose value or content this node itself changes."""
    if node.type == "assignment_expression":
        target = node.child_by_field_name("left")
        while target.type == "array_access":
            target = target.child_by_field_name("array")
        return target
    if node.type == "update_expression":
        return node.named_children[0]
    if node.type == "method_invocation":
        if analyzer._call_name(node) in CHANGING_METHODS:
            receiver = node.child_by_field_name("object")
            if receiver is not None and receiver.type == "identifier":
                return receiver
    return None
