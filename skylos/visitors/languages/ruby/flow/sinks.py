"""Report request data that reaches a command, query, address or loader."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace

from .class_tests import class_is_tested
from .library import SHELL_FLAGS, SHELLS
from .values import (
    CLASS_LOOKUP,
    COMMAND,
    HTML,
    OBJECTS,
    REDIRECT,
    REQUEST_FORGERY,
    SQL,
    YAML_OBJECTS,
    Received,
    Taint,
    Value,
    all_taints,
)
from .variables import COMMAND_LINE

_CONTAINERS = frozenset({"hash", "params"})
# Arguments of a script decide what it runs; they are not input of a service.
_COMMAND_LINE_RULES = frozenset({COMMAND, YAML_OBJECTS})
_PRINTF = frozenset({"/usr/bin/printf", "printf"})


@dataclass(frozen=True)
class Hit:
    rule: str
    path: str
    line: int
    column: int
    taints: frozenset[Taint]

    @property
    def key(self) -> tuple:
        return self.rule, self.path, self.line, self.column

    @property
    def traced(self) -> bool:
        """Whether some of the data is known to come from outside."""
        return any(isinstance(taint.source, str) for taint in self.taints)


def reaching(rule: str, value: Value) -> frozenset[Taint]:
    """The data in ``value`` that is still dangerous for ``rule``."""
    if value.kind in _CONTAINERS:
        return frozenset()
    return frozenset(
        taint
        for taint in all_taints(value)
        if rule not in taint.cleared
        and (taint.source != COMMAND_LINE or rule in _COMMAND_LINE_RULES)
        and (rule != HTML or taint.markup or isinstance(taint.source, Received))
    )


class Sinks:
    """Mixin of ``Evaluation`` that records ``Hit`` rows."""

    def report(self, rule: str, node, value: Value) -> Hit | None:
        """Record ``value`` at a sink when something dangerous can reach it."""
        self.coverage.sink(node)
        taints = reaching(rule, value)
        if not taints:
            return None
        line, column = node.start_point
        hit = Hit(rule, self.file.path, line + 1, column + 1, taints)
        self.add_hit(hit)
        return hit

    def add_hit(self, hit: Hit) -> None:
        known = self.hits.get(hit.key)
        if known is not None:
            hit = replace(hit, taints=hit.taints | known.taints)
        self.hits[hit.key] = hit

    def _inspect(self, rule: str, node, value: Value, reason: str) -> None:
        hit = self.report(rule, node, value)
        if hit is not None and not hit.traced:
            self.coverage.waiting(hit.key, node, reason)
        elif hit is None and not value.known:
            self.coverage.unresolved(node, reason)

    def sql(self, node, value: Value) -> None:
        if value.kind == "list":
            value = value.first() or Value()
        self._inspect(SQL, node, value, "unresolved query input")

    def address(self, node, value: Value) -> None:
        self._inspect(REQUEST_FORGERY, node, value, "unresolved request address")

    def redirect(self, node, value: Value) -> None:
        self._inspect(REDIRECT, node, value, "unresolved redirect address")

    def markup(self, node, value: Value) -> None:
        self._inspect(HTML, node, value, "unresolved HTML output")

    def class_name(self, node, value: Value) -> None:
        if class_is_tested(self.file, node):
            self.coverage.sink(node)
        else:
            self._inspect(CLASS_LOOKUP, node, value, "unresolved class name")

    def objects(self, node, value: Value) -> None:
        self._inspect(OBJECTS, node, value, "unresolved serialized data")

    def yaml(self, node, value: Value) -> None:
        self.coverage.sink(node)
        if value.known and not value.taints:
            return
        hit = self.report(YAML_OBJECTS, node, value)
        if hit is None or not hit.traced:
            self.coverage.review(node)

    def shell(self, node, parts: list[Value]) -> None:
        """A backtick command."""
        self._inspect(COMMAND, node, _whole(parts), "unresolved backtick input")

    def command(self, node, arguments: list[Value], *, complete: bool) -> None:
        """A process started from a command line or a program and its arguments."""
        arguments = [value for value in arguments if value.kind != "hash"]
        if len(arguments) == 1 and arguments[0].kind == "list":
            self._program_call(node, arguments[0].items or ())
        elif not complete or len(arguments) != 1:
            self._program_call(node, arguments if complete else ())
        else:
            reason = "unresolved command-string input"
            self._inspect(COMMAND, node, arguments[0], reason)

    def _program_call(self, node, arguments: Sequence[Value]) -> None:
        """Without a shell only the program itself and shell payloads matter."""
        if not arguments:
            self.coverage.sink(node)
            self.coverage.unresolved(node, "unresolved command argument shape")
        elif self.report(COMMAND, node, _program(arguments[0])) is None:
            self._arguments_of_program(node, arguments)

    def _arguments_of_program(self, node, arguments: Sequence[Value]) -> None:
        program = arguments[0].literal
        if program in SHELLS:
            self._shell_payload(node, arguments)
        elif all(value.known and not value.taints for value in arguments):
            return
        elif program not in _PRINTF or arguments[1].literal != "%s":
            self.coverage.unresolved(
                node, "external executable argument semantics are unsupported"
            )

    def _shell_payload(self, node, arguments: Sequence[Value]) -> None:
        payloads = [
            value
            for flag, value in zip(arguments, arguments[1:])
            if flag.literal in SHELL_FLAGS
        ]
        for payload in payloads:
            self._inspect(COMMAND, node, payload, "unresolved shell payload input")
        if not payloads and any(not value.known for value in arguments):
            self.coverage.unresolved(node, "unresolved shell argument semantics")


def _program(value: Value) -> Value:
    return value.items[0] if value.items else value


def _whole(parts: list[Value]) -> Value:
    return Value(
        taints=frozenset().union(*(all_taints(part) for part in parts)),
        known=all(part.known for part in parts),
    )
