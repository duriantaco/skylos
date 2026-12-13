"""Evaluate one Ruby method body with the values it was given."""

from __future__ import annotations

from dataclasses import dataclass, replace

from .assignments import Assignments
from .binding import bound
from .blocks import Blocks
from .branches import Branches, Round
from .calls import Calls
from .literals import Literals
from .sinks import Hit, Sinks
from .state import State
from .syntax import RubyFile, default_of
from .values import (
    EVERY_RULE,
    NIL,
    UNKNOWN,
    Value,
    all_taints,
    join,
    received,
)
from .variables import Variables

_HANDLERS = {
    "array": "_list",
    "assignment": "_assignment",
    "bare_string": "_string",
    "bare_symbol": "_text",
    "begin": "_sequence",
    "binary": "_binary",
    "block_body": "_sequence",
    "body_statement": "_sequence",
    "break": "_leave_round",
    "call": "_call",
    "case": "_case",
    "case_match": "_case_match",
    "chained_string": "_string",
    "conditional": "_if",
    "constant": "_constant",
    "delimited_symbol": "_string",
    "do": "_sequence",
    "element_reference": "_element",
    "else": "_sequence",
    "elsif": "_if",
    "escape_sequence": "_escape",
    "false": "_false",
    "float": "_number",
    "for": "_for",
    "forward_argument": "_splat",
    "global_variable": "_global",
    "hash": "_hash",
    "hash_splat_argument": "_splat",
    "heredoc_beginning": "_heredoc",
    "heredoc_content": "_text",
    "identifier": "_identifier",
    "if": "_if",
    "if_modifier": "_if",
    "in": "_sequence",
    "instance_variable": "_instance_variable",
    "integer": "_number",
    "interpolation": "_interpolation",
    "next": "_leave_round",
    "nil": "_nil",
    "operator_assignment": "_operator_assignment",
    "pair": "_pair",
    "parenthesized_statements": "_sequence",
    "program": "_sequence",
    "range": "_range",
    "regex": "_regex",
    "rescue_modifier": "_rescue_modifier",
    "return": "_return",
    "right_assignment_list": "_list",
    "scope_resolution": "_constant",
    "self": "_self",
    "simple_symbol": "_symbol",
    "splat_argument": "_splat",
    "string": "_string",
    "string_array": "_list",
    "string_content": "_text",
    "subshell": "_subshell",
    "super": "_super",
    "symbol_array": "_list",
    "then": "_sequence",
    "true": "_true",
    "unary": "_unary",
    "unless": "_if",
    "unless_modifier": "_if",
    "until": "_loop",
    "until_modifier": "_loop",
    "while": "_loop",
    "while_modifier": "_loop",
}
_SKIPPED = frozenset(
    {
        "class",
        "comment",
        "heredoc_body",
        "lambda",
        "method",
        "module",
        "singleton_class",
        "singleton_method",
    }
)


@dataclass(frozen=True)
class Unit:
    """The code being evaluated and the object it runs on."""

    file: RubyFile
    owner: str = ""
    singleton: bool = False
    handler: str = ""
    callback: bool = False


@dataclass(frozen=True)
class Summary:
    """What a method does with the values it is given."""

    returns: Value = UNKNOWN
    hits: tuple[Hit, ...] = ()
    values: tuple[tuple[str, Value], ...] = ()
    defaults: tuple[tuple[str, Value], ...] = ()
    live: bool = True


class Evaluation(Literals, Variables, Assignments, Branches, Blocks, Calls, Sinks):
    def __init__(self, flows, unit: Unit):
        self.flows = flows
        self.unit = unit
        self.file = unit.file
        self.coverage = flows.coverage
        self.rounds: list[Round] = []
        self.hits: dict[tuple, Hit] = {}
        self._returned: list[Value] = []
        self._ends: list[State] = []

    def run(self, body, values: dict[str, Value], definition=None) -> Summary:
        state = State(values)
        defaults = self._defaults(definition, values, state)
        result = self.value(body, state) if body is not None else NIL
        if state.live:
            self.leave(result, state)
        end = State()
        end.become(self._ends)
        kept = {
            name: value
            for name, value in end.values.items()
            if name.startswith(("@", "params[")) or name in values
        }
        return Summary(
            join(self._returned) if self._returned else NIL,
            tuple(self.hits.values()),
            tuple(sorted(kept.items(), key=lambda entry: entry[0])),
            defaults,
            end.live,
        )

    def _defaults(self, definition, values, state) -> tuple:
        if definition is None:
            return ()
        found = []
        for name in values:
            node = default_of(definition, self.file, name)
            if node is not None:
                found.append((name, self.value(node, state)))
        return tuple(found)

    def leave(self, value: Value, state: State) -> None:
        self._returned.append(value)
        self._ends.append(state.copy())

    def value(self, node, state: State) -> Value:
        if node is None:
            return NIL
        if not state.live or node.type in _SKIPPED:
            return UNKNOWN
        handler = _HANDLERS.get(node.type)
        if handler is None:
            return self._other(node, state)
        return getattr(self, handler)(node, state)

    def _other(self, node, state) -> Value:
        for child in node.named_children:
            self.value(child, state)
        return UNKNOWN

    def _self(self, node, state) -> Value:
        return Value(known=True, truthy=True, kind=self.self_kind())

    def _subshell(self, node, state) -> Value:
        parts = [self.value(child, state) for child in node.named_children]
        reason = self.flows.replaces_command(self.unit, "`")
        if reason:
            self.coverage.sink(node)
            self.coverage.unresolved(node, reason)
        else:
            self.shell(node, parts)
        return UNKNOWN

    def _super(self, node, state) -> Value:
        for child in node.named_children:
            self.value(child, state)
        return UNKNOWN

    def instance_variable(self, name: str, state) -> Value:
        return state.values.get(name) or replace(
            received(name), kind=self.flows.stored_kind(self.unit.owner, name)
        )

    # Project methods

    def invoke(self, method, call, arguments, state, *, shared=False, receiver=UNKNOWN):
        """Run a project method and apply what it does to ``state``."""
        summary = self.flows.summary(method, callback=self.unit.callback and shared)
        self.run_block(call, state, [UNKNOWN])
        binding = bound(method, dict(summary.defaults), arguments)
        if shared:
            binding.shares(state)
        else:
            binding.object_fields(receiver)
        for hit in summary.hits:
            self._add_bound_hit(hit, binding)
        returned = binding.value(summary.returns)
        self._apply_effects(summary, binding, state, shared=shared)
        state.live = state.live and summary.live
        return returned

    def invoke_constructor(self, method, call, arguments, state) -> tuple | None:
        summary = self.flows.summary(method)
        binding = bound(method, dict(summary.defaults), arguments)
        for hit in summary.hits:
            self._add_bound_hit(hit, binding)
        self._apply_effects(summary, binding, state, shared=False)
        return tuple(
            (name, binding.value(value).plain())
            for name, value in summary.values
            if name.startswith("@") and "[" not in name
        )

    def _add_bound_hit(self, hit: Hit, binding) -> None:
        self.coverage.answered(hit.key)
        taints = binding.taints(hit.rule, hit.taints)
        if taints:
            self.add_hit(replace(hit, taints=taints))

    def _apply_effects(self, summary: Summary, binding, state, *, shared: bool) -> None:
        for name, value in summary.values:
            own = name.startswith(("@", "params["))
            if own and shared:
                state.values[name] = binding.value(value)
            elif not own:
                given = binding.arguments.get(name, UNKNOWN)
                if value.place == name and given.place:
                    state.prove(((given.place, _settled(value)),))


def _settled(value: Value) -> frozenset[str]:
    """Rules that hold for the argument whenever the method returns."""
    taints = all_taints(value)
    if not taints:
        return frozenset({EVERY_RULE})
    return frozenset.intersection(*(taint.cleared for taint in taints))
