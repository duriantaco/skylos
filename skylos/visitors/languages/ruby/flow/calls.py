"""What a Ruby call returns and which project code it runs."""

from __future__ import annotations

from dataclasses import dataclass, field

from .checks import checked, proof_of
from .data_calls import DataCalls
from .kernel_calls import KernelCalls
from .library import CLASS, INSTANCE, KERNEL_COMMANDS
from .library_calls import LibraryCalls
from .literals import REQUEST_OBJECTS, request_object
from .record_calls import RecordCalls
from .syntax import REST, CallSyntax, call_syntax
from .values import NIL, UNKNOWN, Value
from .web_calls import WebCalls

_NUMBERS_OF = frozenset("count length size to_d to_f to_i to_r".split())


@dataclass
class Arguments:
    positional: list[Value] = field(default_factory=list)
    named: dict[str, Value] = field(default_factory=dict)
    rest: list[Value] = field(default_factory=list)

    def first(self) -> Value:
        return self.positional[0] if self.positional else NIL


class Calls(KernelCalls, LibraryCalls, RecordCalls, WebCalls, DataCalls):
    """Mixin of ``Evaluation``: asks each kind of receiver in turn."""

    def _call(self, node, state) -> Value:
        call = call_syntax(self.file, node)
        if call.receiver is None or call.receiver.type == "self":
            return self._own_call(call, self.arguments(call, state), state)
        receiver = self.value(call.receiver, state)
        arguments = self.arguments(call, state)
        if not state.live:
            return UNKNOWN
        steps = (
            self.library_call,
            self.project_call,
            self.record_call,
            self.request_call,
            self.data_call,
        )
        result = _first_answer(steps, call, receiver, arguments, state)
        if result is None:
            return self._unknown_call(call, receiver, arguments, state)
        return result

    def _unknown_call(self, call, receiver, arguments, state) -> Value:
        if call.name in KERNEL_COMMANDS and call.receiver is not None:
            self.coverage.sink(call.node)
            self.coverage.unresolved(call.node, "command receiver is not known")
        self.run_block(call, state, [UNKNOWN])
        when_true, when_false = checked(call.name, receiver, arguments.positional)
        self._unknown_check(call.name, arguments, state)
        fixed = receiver.known and all(value.known for value in arguments.positional)
        return Value(
            known=call.name in _NUMBERS_OF or (fixed and call.name.endswith("?")),
            when_true=when_true,
            when_false=when_false,
        )

    def arguments(self, call: CallSyntax, state) -> Arguments:
        arguments = Arguments()
        for node in call.positional:
            arguments.positional.append(self.value(node, state))
        for name, node in call.named.items():
            pair = node.type == "pair"
            value = self._pair(node, state) if pair else self.value(node, state)
            arguments.named[name] = value
        for node in call.splats:
            arguments.rest.append(self._spread(node, state))
        return arguments

    def _spread(self, node, state) -> Value:
        if node.type == "pair":
            return self.value(node.child_by_field_name("value"), state)
        if node.type == "forward_argument":
            return state.values.get(REST, UNKNOWN)
        return self._splat(node, state)

    def call_without_arguments(self, node, name: str, state) -> Value:
        return self._own_call(CallSyntax(node, name, None), Arguments(), state)

    def _own_call(self, call: CallSyntax, arguments: Arguments, state) -> Value:
        """A call on ``self``, with or without ``self.`` in front."""
        if not state.live:
            return UNKNOWN
        method = self.flows.own_method(self.unit, call.name)
        if method is not None:
            return self.invoke(method, call, arguments, state, shared=True)
        if self.flows.project.reads_variable(self.unit.owner, call.name):
            return self.instance_variable(f"@{call.name}", state)
        if call.name in REQUEST_OBJECTS and not arguments.positional:
            return state.values.get(call.name) or request_object(call.name)
        owner = Value(known=True, kind=self.self_kind())
        steps = (self.kernel_call, self.record_call, self.framework_call)
        result = _first_answer(steps, call, owner, arguments, state)
        if result is None:
            return self._unknown_call(call, UNKNOWN, arguments, state)
        return result

    def self_kind(self) -> str:
        if not self.unit.owner:
            return ""
        return f"{CLASS if self.unit.singleton else INSTANCE}{self.unit.owner}"

    def _unknown_check(self, name: str, arguments: Arguments, state) -> None:
        """``check_sort!(x)`` of unseen code may raise for a bad ``x``."""
        if name.endswith("!"):
            for value in arguments.positional:
                if value.taints:
                    state.prove(proof_of(value))


def _first_answer(steps, call, receiver, arguments, state) -> Value | None:
    for step in steps:
        result = step(call, receiver, arguments, state)
        if result is not None:
            return result
    return None
