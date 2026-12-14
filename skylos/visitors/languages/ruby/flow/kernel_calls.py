"""Ruby's own functions, called without a receiver."""

from __future__ import annotations

from dataclasses import replace

from .checks import proof_of
from .library import CLASS, KERNEL_COMMANDS
from .text_calls import formatted, list_of
from .values import KNOWN, UNKNOWN, Value

_RAISES = frozenset({"abort", "exit", "exit!", "fail", "raise", "throw"})
_HANDLERS = {
    "Array": "_listed",
    "Float": "_number_of",
    "Integer": "_number_of",
    "Rational": "_number_of",
    "String": "_same_characters",
    "URI": "_same_characters",
    "class": "_own_class",
    "format": "_format",
    "gets": "_line",
    "helpers": "_view",
    "lambda": "_code",
    "loop": "_endless",
    "proc": "_code",
    "sprintf": "_format",
    "view_context": "_view",
}


class KernelCalls:
    """Mixin of ``Evaluation``; a handler answers None for another method."""

    def kernel_call(self, call, owner, arguments, state) -> Value | None:
        if call.name in KERNEL_COMMANDS:
            reason = self.flows.replaces_command(self.unit, call.name)
            self.run_command(call, arguments, reason)
            return UNKNOWN
        if call.name in _RAISES:
            state.live = False
            return UNKNOWN
        handler = _HANDLERS.get(call.name)
        if handler is None:
            return None
        return getattr(self, handler)(call, arguments, state)

    def run_command(self, call, arguments, reason: str) -> None:
        if reason:
            self.coverage.sink(call.node)
            self.coverage.unresolved(call.node, reason)
        else:
            self.command(call.node, arguments.positional, complete=not arguments.rest)

    def _number_of(self, call, arguments, state) -> Value:
        """``Integer(x)`` raises unless ``x`` is a number."""
        state.prove(proof_of(arguments.first()))
        return KNOWN

    def _same_characters(self, call, arguments, state) -> Value:
        return replace(arguments.first(), kind="")

    def _listed(self, call, arguments, state) -> Value:
        first = arguments.first()
        return first if first.kind == "list" else list_of([first])

    def _format(self, call, arguments, state) -> Value | None:
        if not arguments.positional:
            return None
        template, *values = arguments.positional
        if arguments.named:
            fields = tuple(arguments.named.items())
            return formatted(template, Value(known=True, fields=fields))
        if len(values) == 1 and values[0].fields is not None:
            return formatted(template, values[0])
        return formatted(template, list_of(values))

    def _line(self, call, arguments, state) -> Value:
        return self.standard_input()

    def _code(self, call, arguments, state) -> Value:
        return KNOWN

    def _view(self, call, arguments, state) -> Value:
        return Value(known=True, kind="view")

    def _own_class(self, call, arguments, state) -> Value | None:
        if not self.unit.owner:
            return None
        return Value(known=True, kind=f"{CLASS}{self.unit.owner}")

    def _endless(self, call, arguments, state) -> Value | None:
        if call.block is None:
            return None
        self.loop_block(call, state)
        return UNKNOWN
