"""Blocks: what they receive, and what the method that runs them returns."""

from __future__ import annotations

from dataclasses import dataclass, replace

from .branches import Round, proofs
from .state import State
from .syntax import body_of, parameters_of
from .text_calls import list_of, text_result
from .values import (
    NIL,
    UNKNOWN,
    Proof,
    Value,
    all_taints,
    both,
    clear,
    element,
    join,
)

_VISITS = frozenset(
    """each each_entry each_key each_pair each_slice each_value each_with_index
    reverse_each tap""".split()
)
_MAPS = frozenset(
    """collect collect_concat each_with_object filter_map flat_map inject map map!
    reduce then to_h transform_values yield_self""".split()
)
_FILTERS = frozenset(
    """delete_if detect drop_while filter filter! find find_all group_by index_by
    keep_if max_by min_by partition reject reject! select select! sort_by sort_by!
    take_while uniq""".split()
)
_REJECTS = frozenset({"delete_if", "drop_while", "reject", "reject!"})
_SINGLE = frozenset({"detect", "find", "max_by", "min_by"})
_WHOLE = frozenset({"tap", "then", "yield_self"})
_TESTS = frozenset({"all?", "any?"})


@dataclass(frozen=True)
class BlockRun:
    value: Value
    places: tuple[str, ...] = ()


class Blocks:
    """Mixin of ``Evaluation`` for code handed to another method."""

    def run_block(self, call, state, values: list[Value]) -> BlockRun:
        """Evaluate the block of ``call``, which may run any number of times."""
        node = call.block
        if node is None or not state.live:
            return BlockRun(UNKNOWN)
        inner = state.copy()
        inner.forget_places(node.start_byte, node.end_byte)
        bound = self._bind_block(node, values, inner)
        places = tuple(inner.values[name].place for name in bound)
        self.rounds.append(Round())
        result = self.value(body_of(node), inner)
        ended = self.rounds.pop()
        results = [*([result] if inner.live else ()), *ended.values]
        self._leave_block(state, [inner, *ended.states], set(bound))
        return BlockRun(join(results) if results else NIL, places)

    def _bind_block(self, node, values: list[Value], inner: State) -> list[str]:
        names = []
        for position, parameter in enumerate(parameters_of(self.file, node)):
            value = values[position] if position < len(values) else UNKNOWN
            if parameter.name:
                self.store(parameter.name, value.plain(), node, inner)
                names.append(parameter.name)
        return names

    def _leave_block(self, state: State, ends: list[State], bound: set[str]) -> None:
        """Variables of the block end with it; those around it keep its writes."""
        outer = dict(state.values)
        after = State()
        after.become([state.copy(), *ends])
        state.values = {
            name: outer[name] if name in bound else value
            for name, value in after.values.items()
            if name in outer or (name.startswith("@") and name not in bound)
        }

    def loop_block(self, call, state) -> None:
        node = call.block

        def round_of(current: State) -> None:
            self.value(body_of(node), current)

        self.repeat(node, state, round_of)

    def block_result(self, call, receiver, arguments, state) -> Value | None:
        """The result of an iterator, or None when ``call`` is not one."""
        name = call.name
        if name not in _VISITS | _MAPS | _FILTERS | _TESTS:
            return None
        if call.block is None:
            if call.block_argument is None:
                return None
            return self._symbol_block(call, receiver)
        item = receiver if name in _WHOLE else element(receiver, None)
        run = self.run_block(call, state, self._block_values(name, item, arguments))
        if name in _VISITS:
            return receiver
        if name in _TESTS:
            return self._tested(name, receiver, run)
        if name in _MAPS:
            return self._mapped(name, run, arguments, state)
        return self._filtered(name, receiver, item, run)

    def _block_values(self, name: str, item: Value, arguments) -> list[Value]:
        if name in {"inject", "reduce"}:
            return [join([item, arguments.first()]), item]
        if name == "each_with_object":
            return [item, arguments.first()]
        return [item, UNKNOWN if name == "each_with_index" else item]

    def _mapped(self, name: str, run: BlockRun, arguments, state) -> Value:
        if name in {"inject", "reduce", "then", "yield_self"}:
            return run.value
        if name == "each_with_object":
            return Value(all_taints(arguments.first()) | all_taints(run.value))
        return Value(all_taints(run.value), known=run.value.known, kind="list")

    def _filtered(self, name: str, receiver, item: Value, run: BlockRun) -> Value:
        when_true, when_false = proofs(run.value)
        proof = dict(when_false if name in _REJECTS else when_true)
        kept = item
        for place in run.places[:1]:
            kept = clear(item, proof.get(place, ()))
        kept = Value(all_taints(kept), known=receiver.known)
        return kept if name in _SINGLE else replace(kept, kind="list")

    def _tested(self, name: str, receiver: Value, run: BlockRun) -> Value:
        when_true = proofs(run.value)[0]
        outside: Proof = tuple(
            entry for entry in when_true if entry[0] not in run.places
        )
        if name == "all?" and receiver.place:
            rules = dict(when_true).get(run.places[0] if run.places else "")
            if rules:
                outside = both(outside, ((receiver.place, rules),))
        return Value(known=receiver.known, when_true=outside)

    def _symbol_block(self, call, receiver: Value) -> Value:
        """``map(&:strip)``"""
        name = self.file.text(call.block_argument).removeprefix("&:")
        item = element(receiver, None)
        if call.name in _FILTERS | _VISITS:
            return receiver.plain()
        if call.name in _TESTS:
            return UNKNOWN
        if name in self.flows.project.replaced_methods:
            return UNKNOWN
        if receiver.items is not None:
            results = [text_result(name, part, []) for part in receiver.items]
            return list_of([result or UNKNOWN for result in results])
        result = text_result(name, item, []) or UNKNOWN
        return Value(all_taints(result), known=receiver.known, kind="list")
