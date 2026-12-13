"""Follow values through the loops of a Java method."""

from __future__ import annotations

from dataclasses import dataclass

from .path_walk import PathWalk, Target, written_name
from .value_facts import FIXED, JavaTaint, ValueSnapshot

_MAX_LOOP_PASSES = 10


@dataclass(frozen=True)
class _Loop:
    label: str
    body: object
    condition: object | None = None
    updates: tuple = ()
    element: object | None = None
    runs_before_test: bool = False


class LoopFlow:
    def __init__(self, walk: PathWalk) -> None:
        self._walk = walk

    def while_loop(self, node, state, *, collect: bool) -> None:
        loop = _Loop(
            self._walk.take_label(),
            node.child_by_field_name("body"),
            condition=node.child_by_field_name("condition"),
            runs_before_test=node.type == "do_statement",
        )
        self._run_loop(loop, state, collect)

    def for_loop(self, node, state, *, collect: bool) -> None:
        loop = _Loop(
            self._walk.take_label(),
            node.child_by_field_name("body"),
            condition=node.child_by_field_name("condition"),
            updates=tuple(node.children_by_field_name("update")),
        )
        for init in node.children_by_field_name("init"):
            if init.type == "local_variable_declaration":
                self._walk.process(init, state, collect=collect)
            else:
                self._walk.evaluate(init, state, collect=collect)
        self._run_loop(loop, state, collect)

    def for_each(self, node, state, *, collect: bool) -> None:
        label = self._walk.take_label()
        self._walk.evaluate(node.child_by_field_name("value"), state, collect=collect)
        loop = _Loop(label, node.child_by_field_name("body"), element=node)
        self._run_loop(loop, state, collect)

    def _run_loop(self, loop: _Loop, state, collect: bool) -> None:
        self._loop_head(loop, state).restore(state)
        exits = self._iterate(loop, state, collect=collect)
        if self._walk.in_trial and not state.exited:
            exits += self._enter(loop, state, collect=False)
        state.exited = True
        self._walk.go_on(state, exits)

    def _loop_head(self, loop: _Loop, state) -> ValueSnapshot:
        """The facts that hold at the start of every iteration. A loop inside a
        trial run is not repeated, so nesting does not multiply the work: the
        trials of the outer loop carry its values from pass to pass."""
        head = ValueSnapshot.of(state)
        names, keys = self._changed_by(loop)
        for name in names:
            head.constants.pop(name, None)
            self._walk.analyzer.stored.forget_entries(name, state)
        if not keys:
            return head
        if not self._walk.in_trial:
            self._walk.in_trial = True
            head, is_settled = self._settle(loop, state, head)
            self._walk.in_trial = False
            if is_settled:
                return head
        head.fixed -= keys
        return head

    def _settle(self, loop: _Loop, state, head) -> tuple[ValueSnapshot, bool]:
        """Repeat the loop until another iteration no longer changes ``head``."""
        for _ in range(_MAX_LOOP_PASSES):
            trial = state.copy()
            head.restore(trial)
            self._iterate(loop, trial, collect=False)
            if trial.exited:
                return head, True
            joined = ValueSnapshot.join([head, ValueSnapshot.of(trial)])
            if joined == head:
                return head, True
            head = joined
        return head, False

    def _changed_by(self, loop: _Loop) -> tuple[set[str], set[int | None]]:
        """What one iteration can change for the next one: the names of the
        variables, and the keys of those that can hold request data. The key is
        ``None`` for a variable this file does not declare."""
        names = set()
        keys = set()
        parts = [loop.condition, loop.body, *loop.updates]
        for part in filter(None, parts):
            for node in self._walk.analyzer._iter_nodes(part):
                target = written_name(self._walk.analyzer, node)
                if target is None:
                    continue
                binding = None
                if target.type == "identifier":
                    binding = self._walk.values.bindings.binding(target)
                if binding is None:
                    keys.add(None)
                elif not self._outlives_iteration(binding, loop):
                    continue
                elif not self._walk.values.has_fixed_type(
                    binding, search_project=False
                ):
                    keys.add(binding.key)
                names.add(self._walk.analyzer._assignment_target_name(target))
        return names, keys

    @staticmethod
    def _outlives_iteration(binding, loop: _Loop) -> bool:
        return not loop.body.start_byte <= binding.key < loop.body.end_byte

    def _iterate(self, loop: _Loop, state, *, collect: bool) -> list[ValueSnapshot]:
        """Walk one iteration up to its end, where ``state`` is exited if the
        loop cannot repeat. Returns the values at each way out of the loop."""
        target = Target(loop.label, "loop")
        exits = self._enter(loop, state, collect=collect)
        self._walk.targets.append(target)
        self._walk.process(loop.body, state, collect=collect)
        self._walk.targets.pop()
        self._walk.go_on(state, target.continues)
        for update in loop.updates:
            self._walk.evaluate(update, state, collect=collect)
        if loop.runs_before_test:
            exits += self._test(loop.condition, state, collect)
        return exits + target.breaks

    def _enter(self, loop: _Loop, state, *, collect: bool) -> list[ValueSnapshot]:
        """Go from the head of the loop into its body, or out of the loop."""
        if loop.runs_before_test:
            return []
        if loop.element is None:
            return self._test(loop.condition, state, collect)
        end = ValueSnapshot.of(state)
        self._bind_element(loop.element, state)
        return [end]

    def _test(self, condition, state, collect: bool) -> list[ValueSnapshot]:
        """Evaluate a loop condition and go on as if it held."""
        if condition is None:
            return []
        self._walk.evaluate(condition, state, collect=collect)
        test = self._walk.analyzer._strip_parentheses(condition)
        if state.exited or test.type == "true":
            return []
        narrowing = self._walk.values.narrowing
        end = ValueSnapshot.of(narrowing.view(condition, state, outcome=False))
        narrowing.assume(condition, state, outcome=True)
        return [end]

    def _bind_element(self, node, state) -> None:
        source = node.child_by_field_name("value")
        facts = JavaTaint()
        if self._walk.values.collections.holds(source):
            facts = FIXED
        elif self._walk.analyzer._expr_facts(source, state).tainted:
            facts = JavaTaint(tainted=True)
        self._walk.analyzer._bind_name(node.child_by_field_name("name"), facts, state)
