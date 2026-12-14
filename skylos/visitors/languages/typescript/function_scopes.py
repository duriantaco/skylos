"""Where a name of one JavaScript or TypeScript file is declared and used."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .express_taint import (
    _FUNCTION_TYPES,
    _FileContext,
    _HandlerSpec,
    _HandlerTaint,
    _iter_nodes,
    _param_nodes,
    _param_pattern,
    _pattern_names,
    _text,
)

_NAME_NODES = frozenset({"identifier", "shorthand_property_identifier"})


def enclosing_function(node):
    current = node.parent
    while current is not None and current.type not in _FUNCTION_TYPES:
        current = current.parent
    return current


def static_key(source: bytes, node) -> str:
    return _text(source, node).strip("'\"")


@dataclass(frozen=True)
class Binding:
    """The function that declares a name, and its parameter that holds it."""

    function: Any
    parameter: Any = None


class FunctionScopes:
    def __init__(self, ctx: _FileContext) -> None:
        self.ctx = ctx
        self._assignments: dict[int, _HandlerTaint] = {}

    def assignments(self, function) -> _HandlerTaint:
        """What the body of ``function`` assigns, and the guards it has."""
        if function.id not in self._assignments:
            self._assignments[function.id] = _HandlerTaint(
                self.ctx, _HandlerSpec(func=function, framework="")
            )
        return self._assignments[function.id]

    def parameters(self, function) -> dict[str, Any]:
        names = {}
        for parameter in _param_nodes(function):
            pattern = _param_pattern(parameter)
            if pattern is not None:
                names.update(
                    dict.fromkeys(_pattern_names(self.ctx.source, pattern), parameter)
                )
        return names

    def declares(self, function, name: str) -> bool:
        return name in self.assignments(function).events or name in self.parameters(
            function
        )

    def binding(self, node, name: str) -> Binding | None:
        """The nearest declaration of ``name`` around ``node``; a parameter that
        the body assigns again is not held by the parameter alone."""
        function = enclosing_function(node)
        while function is not None:
            if name in self.assignments(function).events:
                return Binding(function)
            parameter = self.parameters(function).get(name)
            if parameter is not None:
                return Binding(function, parameter)
            function = enclosing_function(function)
        return None

    def uses(self, name: str):
        for node in _iter_nodes(self.ctx.root):
            if node.type in _NAME_NODES and _text(self.ctx.source, node) == name:
                yield node

    def returned(self, function) -> list:
        """What a synchronous function returns; empty when that is not known."""
        body = function.child_by_field_name("body")
        if body is None or _text(self.ctx.source, function).startswith("async"):
            return []
        if body.type != "statement_block":
            return [body]
        return self.assignments(function).return_values()
