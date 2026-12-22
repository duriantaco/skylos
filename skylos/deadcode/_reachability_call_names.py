"""Texts that every caller in the project passes for a function's parameter."""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from typing import TYPE_CHECKING

from skylos.deadcode._reachability_bindings import bound_names

if TYPE_CHECKING:
    from skylos.deadcode._reachability_graph import SourceIndex

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SCOPES = (*_FUNCTIONS, ast.Lambda, ast.ClassDef)
_MAX_DEPTH = 4


class CallerNames:
    """Every use of a function name, read once for the whole project.

    A use other than a direct call, such as an alias, a callback, a decorator,
    a string or an import under a new name, means unknown callers.
    """

    def __init__(self, index: SourceIndex) -> None:
        self._index = index
        self._calls: dict[str, list[ast.Call]] = defaultdict(list)
        self._unknown: set[str] = set()
        self._scopes: dict[int, ast.AST | None] = {}
        self._defined: dict[str, int] = defaultdict(int)
        for module in index.modules.values():
            self._read(module.tree)

    def _read(self, tree: ast.Module) -> None:
        pending: list[tuple[ast.AST, ast.AST | None, bool]] = [(tree, None, False)]
        while pending:
            node, scope, called = pending.pop()
            if isinstance(node, (ast.Call, ast.Subscript)):
                self._scopes[id(node)] = scope
            self._note(node, called)
            inner = node if isinstance(node, _SCOPES) else scope
            for child in ast.iter_child_nodes(node):
                callee = isinstance(node, ast.Call) and child is node.func
                if callee and isinstance(child, (ast.Name, ast.Attribute)):
                    name = child.id if isinstance(child, ast.Name) else child.attr
                    self._calls[name].append(node)
                pending.append((child, inner, callee))

    def _note(self, node: ast.AST, called: bool) -> None:
        if isinstance(node, _FUNCTIONS):
            self._defined[node.name] += 1
        elif isinstance(node, ast.ClassDef):
            self._unknown.add(node.name)
        elif isinstance(node, ast.Name) and not called:
            self._unknown.add(node.id)
        elif isinstance(node, ast.Attribute) and not called:
            self._unknown.add(node.attr)
        elif isinstance(node, ast.alias) and node.asname not in {None, node.name}:
            self._unknown.add(node.name.rpartition(".")[2])
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            self._unknown.update(node.names)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            self._unknown.update(re.findall(r"\w+", node.value))

    def passed_to(self, lookup: ast.AST, name: ast.AST) -> frozenset[str] | None:
        """All texts that ``name`` can hold at ``lookup``, or None if unknown."""
        if not isinstance(name, ast.Name):
            return None
        return self._parameter_texts(self._scopes.get(id(lookup)), name.id, 0)

    def _parameter_texts(
        self, function: ast.AST | None, parameter: str, depth: int
    ) -> frozenset[str] | None:
        if depth >= _MAX_DEPTH or not self._callers_are_known(function):
            return None
        position = _parameter_position(function, parameter)
        if position is None:
            return None
        calls = self._calls.get(function.name, ())
        if not calls:
            return None
        texts: set[str] = set()
        for call in calls:
            value = _argument(call, parameter, position)
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                texts.add(value.value)
                continue
            if not isinstance(value, ast.Name):
                return None
            passed = self._parameter_texts(
                self._scopes.get(id(call)), value.id, depth + 1
            )
            if passed is None:
                return None
            texts |= passed
        return frozenset(texts)

    def _callers_are_known(self, function: ast.AST | None) -> bool:
        if not isinstance(function, _FUNCTIONS) or function.decorator_list:
            return False
        if self._defined[function.name] != 1 or function.name in self._unknown:
            return False
        keys = self._index.by_simple_name.get(function.name, ())
        if len(keys) != 1:
            return False
        (key,) = keys
        definition = self._index.candidates.get(key)
        return (
            definition is not None
            and key not in self._index.method_classes
            and key not in self._index.nested_parents
            and not getattr(definition, "is_exported", False)
        )


def _parameter_position(function: ast.AST, parameter: str) -> int | None:
    """Index of an argument that the body never changes, or None."""
    positional = [*function.args.posonlyargs, *function.args.args]
    names = [argument.arg for argument in [*positional, *function.args.kwonlyargs]]
    if parameter not in names:
        return None
    if bound_names(function.body).counts[parameter]:
        return None
    for node in ast.walk(function):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and parameter in node.names:
            return None
        if isinstance(node, ast.Call) and _reads_locals(node):
            return None
    position = names.index(parameter)
    return position if position < len(positional) else len(positional) + position


def _reads_locals(call: ast.Call) -> bool:
    return isinstance(call.func, ast.Name) and call.func.id in {"exec", "eval"}


def _argument(call: ast.Call, parameter: str, position: int) -> ast.AST | None:
    """The value a call passes, or None when it is missing or unpacked."""
    if any(isinstance(argument, ast.Starred) for argument in call.args[: position + 1]):
        return None
    if position < len(call.args):
        return call.args[position]
    for keyword in call.keywords:
        if keyword.arg == parameter:
            return keyword.value
    return None
