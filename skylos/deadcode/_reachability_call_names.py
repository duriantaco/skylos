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
_KEYWORD_ONLY = -1


class CallerNames:
    """Every use of a function name, read once for the whole project.

    A use other than a direct call, such as an alias, a callback, a decorator
    or a string, means unknown callers. An import under a new name is followed.
    """

    def __init__(self, index: SourceIndex) -> None:
        self._index = index
        self._calls: dict[str, list[ast.Call]] = defaultdict(list)
        self._unknown: set[str] = set()
        self._scopes: dict[int, ast.AST | None] = {}
        self._defined: dict[str, int] = defaultdict(int)
        self._renamed: dict[str, set[str]] = defaultdict(set)
        self._trees: dict[int, ast.Module] = {}
        for module in index.modules.values():
            self._read(module.tree)

    def _read(self, tree: ast.Module) -> None:
        pending: list[tuple[ast.AST, ast.AST | None, bool]] = [(tree, None, False)]
        while pending:
            node, scope, called = pending.pop()
            if isinstance(node, (ast.Call, ast.Subscript)):
                self._scopes[id(node)] = scope
            self._note(node, called)
            body = set(node.body) if isinstance(node, _FUNCTIONS) else None
            inner = node if isinstance(node, _SCOPES) else scope
            callee = node.func if isinstance(node, ast.Call) else None
            if isinstance(callee, (ast.Name, ast.Attribute)):
                self._calls[_last_name(callee)].append(node)
                self._trees[id(node)] = tree
            pending.extend(
                (
                    child,
                    inner if body is None or child in body else None,
                    child is callee,
                )
                for child in ast.iter_child_nodes(node)
            )

    def _note(self, node: ast.AST, called: bool) -> None:
        if isinstance(node, _FUNCTIONS):
            self._defined[node.name] += 1
        elif isinstance(node, ast.alias):
            if node.asname not in {None, node.name}:
                self._renamed[node.name.rpartition(".")[2]].add(node.asname)
        elif not called:
            self._unknown.update(_other_uses(node))

    def passed_to(self, lookup: ast.AST, name: ast.AST) -> frozenset[str] | None:
        """All texts that ``name`` can hold at ``lookup``, or None if unknown."""
        if not isinstance(name, ast.Name):
            return None
        return self._parameter_texts(self._scopes.get(id(lookup)), name.id, 0)

    def replaced_before_calls(
        self, lookup: ast.AST, module_names: set[str]
    ) -> frozenset[str]:
        """Members that the only calling module overwrites before its first call."""
        function = self._scopes.get(id(lookup))
        calls = self._calls_of(function.name) if function is not None else []
        tree = self._only_calling_module(calls)
        if tree is None:
            return frozenset()
        first = min(call.lineno for call in calls)
        return frozenset(
            target.attr
            for target in _targets_above(tree, first)
            if _is_member_of(target, tree, module_names)
        )

    def _only_calling_module(self, calls: list[ast.Call]) -> ast.Module | None:
        """The one module that makes every call outside of its functions."""
        trees = {id(self._trees[id(call)]): self._trees[id(call)] for call in calls}
        if len(trees) != 1 or any(self._scopes[id(call)] for call in calls):
            return None
        return next(iter(trees.values()))

    def _names_of(self, name: str) -> set[str]:
        """The name itself and every name that an import gives to it."""
        names, pending = set(), [name]
        while pending:
            current = pending.pop()
            if current not in names:
                names.add(current)
                pending.extend(self._renamed.get(current, ()))
        return names

    def _calls_of(self, name: str) -> list[ast.Call]:
        return [
            call
            for used in sorted(self._names_of(name))
            for call in self._calls.get(used, ())
        ]

    def _parameter_texts(
        self, function: ast.AST | None, parameter: str, depth: int
    ) -> frozenset[str] | None:
        if depth >= _MAX_DEPTH or not self._callers_are_known(function):
            return None
        position = _parameter_position(function, parameter)
        if position is None:
            return None
        calls = self._calls_of(function.name)
        texts: set[str] = set()
        for call in calls:
            value = _argument(call, parameter, position)
            passed = self._value_texts(call, value, depth)
            if passed is None:
                return None
            texts |= passed
        return frozenset(texts) if calls else None

    def _value_texts(
        self, call: ast.Call, value: ast.AST | None, depth: int
    ) -> frozenset[str] | None:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            return frozenset({value.value})
        if not isinstance(value, ast.Name):
            return None
        return self._parameter_texts(self._scopes.get(id(call)), value.id, depth + 1)

    def _callers_are_known(self, function: ast.AST | None) -> bool:
        if not isinstance(function, _FUNCTIONS) or function.decorator_list:
            return False
        names = self._names_of(function.name)
        if sum(self._defined[name] for name in names) != 1:
            return False
        if not names.isdisjoint(self._unknown):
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


def _targets_above(tree: ast.Module, line: int) -> list[ast.AST]:
    return [
        target
        for statement in tree.body
        if isinstance(statement, ast.Assign) and statement.end_lineno < line
        for target in statement.targets
    ]


def _is_member_of(target: ast.AST, tree: ast.Module, module_names: set[str]) -> bool:
    """``app.member`` where the file imports ``app`` as the named module."""
    if not (isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)):
        return False
    bound = target.value.id
    return bound_names(tree.body).counts[bound] == 1 and any(
        isinstance(statement, ast.Import)
        and any(
            alias.name in module_names and (alias.asname or alias.name) == bound
            for alias in statement.names
        )
        for statement in tree.body
    )


def _last_name(node: ast.Name | ast.Attribute) -> str:
    return node.id if isinstance(node, ast.Name) else node.attr


def _other_uses(node: ast.AST) -> list[str]:
    """Names that ``node`` mentions without calling them."""
    if isinstance(node, (ast.Name, ast.Attribute)):
        return [_last_name(node)]
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return node.names
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return re.findall(r"\w+", node.value)
    return [node.name] if isinstance(node, ast.ClassDef) else []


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
    # A keyword matching a positional-only parameter can instead enter **kwargs.
    if position < len(function.args.posonlyargs) and function.args.kwarg is not None:
        return None
    return position if position < len(positional) else _KEYWORD_ONLY


def _reads_locals(call: ast.Call) -> bool:
    return isinstance(call.func, ast.Name) and call.func.id in {"exec", "eval"}


def _argument(call: ast.Call, parameter: str, position: int) -> ast.AST | None:
    """The value a call passes, or None when it is missing or unpacked."""
    if any(isinstance(argument, ast.Starred) for argument in call.args[: position + 1]):
        return None
    if position != _KEYWORD_ONLY and position < len(call.args):
        return call.args[position]
    for keyword in call.keywords:
        if keyword.arg == parameter:
            return keyword.value
    return None
