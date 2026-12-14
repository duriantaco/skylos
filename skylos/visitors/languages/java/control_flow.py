"""Follow loops, ``switch``, ``try`` and jumps through a Java method.

A fact about a value survives only if it holds on every path that reaches the
next statement. Paths are recorded as ``ValueSnapshot``; the other parts of the
flow state are walked in source order.
"""

from __future__ import annotations

from .loop_flow import LoopFlow
from .path_walk import PathWalk, Target, written_name
from .switch_flow import SwitchFlow
from .value_facts import ValueSnapshot

_LABELED_JUMPS = frozenset(
    {
        "do_statement",
        "enhanced_for_statement",
        "for_statement",
        "switch_expression",
        "while_statement",
    }
)


class ControlFlow:
    def __init__(self, analyzer, values) -> None:
        self._walk = PathWalk(analyzer, values)
        self.record = self._walk.record
        self.go_on = self._walk.go_on
        loops = LoopFlow(self._walk)
        self._handlers = {
            "break_statement": self._jump,
            "continue_statement": self._jump,
            "do_statement": loops.while_loop,
            "enhanced_for_statement": loops.for_each,
            "for_statement": loops.for_loop,
            "labeled_statement": self._labeled,
            "switch_expression": SwitchFlow(self._walk).switch,
            "try_statement": self._try,
            "try_with_resources_statement": self._try,
            "while_statement": loops.while_loop,
        }

    def process(self, statement, state, *, collect: bool) -> bool:
        """Walk ``statement`` if it is one of the statements modeled here."""
        handler = self._handlers.get(statement.type)
        if handler is None:
            return False
        handler(statement, state, collect=collect)
        return True

    def _jump(self, statement, state, collect: bool) -> None:
        label = "".join(
            self._walk.analyzer._text(child)
            for child in statement.named_children
            if child.type == "identifier"
        )
        is_break = statement.type == "break_statement"
        for target in reversed(self._walk.targets):
            if target.accepts(label, is_break=is_break):
                points = target.breaks if is_break else target.continues
                points.append(ValueSnapshot.of(state))
                break
        state.exited = True

    def _labeled(self, statement, state, collect: bool) -> None:
        name, *_, body = statement.named_children
        label = self._walk.analyzer._text(name)
        if body.type in _LABELED_JUMPS:
            self._walk.label = label
            self._walk.process(body, state, collect=collect)
            return
        target = Target(label, "block")
        self._walk.targets.append(target)
        self._walk.process(body, state, collect=collect)
        self._walk.targets.pop()
        self._walk.go_on(state, target.breaks)

    def _try(self, node, state, collect: bool) -> None:
        parts = {"catch_clause": [], "finally_clause": [], "resource_specification": []}
        for child in node.named_children:
            parts.get(child.type, []).append(child)
        jumps = [
            (points, len(points))
            for target in self._walk.targets
            for points in (target.breaks, target.continues)
        ]
        everywhere = self._open_try(state)
        in_body = self._open_try(state)
        for specification in parts["resource_specification"]:
            for resource in specification.named_children:
                self._walk.analyzer._process_resource(
                    resource, state, collect_findings=collect
                )
        self._walk.process(node.child_by_field_name("body"), state, collect=collect)
        self._close_try(state)
        exits = [] if state.exited else [ValueSnapshot.of(state)]
        for clause in parts["catch_clause"]:
            in_body[0].restore(state)
            state.exited = False
            self._walk.process(
                clause.child_by_field_name("body"), state, collect=collect
            )
            exits += [] if state.exited else [ValueSnapshot.of(state)]
        self._close_try(state)
        state.exited = True
        self._walk.go_on(state, exits)
        for clause in parts["finally_clause"]:
            self._finally(
                clause.named_children[-1], everywhere[0], jumps, state, collect
            )

    def _open_try(self, state) -> list[ValueSnapshot]:
        points = [ValueSnapshot.of(state)]
        self._walk.open_tries.append(points)
        return points

    def _close_try(self, state) -> None:
        self._walk.record(state)
        self._walk.open_tries.pop()

    def _finally(self, block, anywhere, jumps, state, collect: bool) -> None:
        """Walk the block once for findings, from wherever the ``try`` was left,
        and once more to learn the values after a normal end."""
        normal = state.copy()
        anywhere.restore(state)
        state.exited = False
        self._walk.process(block, state, collect=collect)
        normal.exited = normal.exited or state.exited
        if self._writes(block):
            after = ValueSnapshot.of(state)
            for points, start in jumps:
                points[start:] = [
                    ValueSnapshot.join([point, after]) for point in points[start:]
                ]
            is_repeated = not self._walk.in_trial and self._walk.repeat(
                lambda: self._walk.process(block, normal, collect=False)
            )
            if not is_repeated:
                after.restore(normal)
        ValueSnapshot.of(normal).restore(state)
        state.exited = normal.exited

    def _writes(self, block) -> bool:
        return any(
            written_name(self._walk.analyzer, node) is not None
            for node in self._walk.analyzer._iter_nodes(block)
        )
