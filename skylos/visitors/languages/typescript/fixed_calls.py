"""What a call returns: a number, unchanged proven text, or a same-file helper's
result for proven arguments."""

from __future__ import annotations

from dataclasses import replace

from .express_taint import _call_args, _param_nodes, _param_pattern, _pattern_names, _text, _unwrap

_NUMBER_FUNCTIONS = frozenset({"Number", "parseInt", "parseFloat", "BigInt", "Boolean"})
_NUMBER_OWNERS = frozenset({"Math", "Number"})
_NUMBER_METHODS = frozenset({"getTime", "indexOf", "lastIndexOf", "findIndex", "toFixed"})
_SAME_TEXT_METHODS = frozenset(
    {"toString", "valueOf", "trim", "trimStart", "trimEnd", "toUpperCase",
     "toLowerCase", "toISOString"}
)  # fmt: skip
# ``pg`` and ``mysql``/``mysql2`` quoting; these names belong to no other API.
_SQL_QUOTING_METHODS = frozenset({"escapeId", "escapeIdentifier", "escapeLiteral"})


class FixedCalls:
    def __init__(self, proof) -> None:
        self.proof = proof
        self.ctx = proof.ctx
        self.scopes = proof.scopes
        self.source = proof.source

    def is_fixed(self, node, at) -> bool:
        callee = _unwrap(node.child_by_field_name("function"))
        args = _call_args(node)
        if callee.type == "identifier":
            return self._function_call(callee, args, at)
        return callee.type == "member_expression" and self._method_call(callee, args, at)

    def _method_call(self, callee, args, at) -> bool:
        method = _text(self.source, callee.child_by_field_name("property"))
        owner = _unwrap(callee.child_by_field_name("object"))
        owner_name = _text(self.source, owner)
        if method in _NUMBER_METHODS:
            return True
        if method in _SAME_TEXT_METHODS:
            return self.proof.value(owner, at)
        if method in _SQL_QUOTING_METHODS:
            return self.proof.sql and self.ctx.object_method(owner, method) is None
        if method == "join":
            return (not args or self.proof.value(args[0], at)) and self.proof.items(owner, at)
        return self._is_global_object(owner) and (
            owner_name in _NUMBER_OWNERS or (owner_name, method) == ("Date", "now")
        )

    def _is_global_object(self, owner) -> bool:
        return owner.type == "identifier" and self.ctx.is_global(owner)

    def _function_call(self, callee, args, at) -> bool:
        name = _text(self.source, callee)
        if self.ctx.is_global(callee):
            return name in _NUMBER_FUNCTIONS or (
                name == "String" and len(args) == 1 and self.proof.value(args[0], at)
            )
        function = self.ctx.function_at(callee)
        if function is None:
            return False
        return self.returns_fixed(
            function, replace(at, env=self._proven_arguments(function, args, at))
        )

    def returns_fixed(self, function, at) -> bool:
        """``at.env`` says which parameters of ``function`` are proven."""
        results = self.scopes.returned(function)
        env = {
            (owner, name): proven and not self._is_reassigned(function, owner, name)
            for (owner, name), proven in at.env.items()
        }
        return bool(results) and all(
            self.proof.value(result, replace(at, sink=result, env=env)) for result in results
        )

    def _is_reassigned(self, function, owner: int, name: str) -> bool:
        return owner == function.id and name in self.scopes.assignments(function).events

    def _proven_arguments(self, function, args, at) -> dict[tuple[int, str], bool]:
        proven = {}
        for index, parameter in enumerate(_param_nodes(function)):
            pattern = _param_pattern(parameter)
            value = parameter.child_by_field_name("value")
            if index < len(args):
                value = args[index]
            fixed = pattern.type == "identifier" and self.proof.value(value, at)
            for name in _pattern_names(self.source, pattern):
                proven[function.id, name] = fixed
        return proven
