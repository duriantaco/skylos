"""Facts about newly created objects, mostly constant lists and tables."""

from __future__ import annotations

from collections.abc import Iterable

from . import vocabulary
from .facts import (
    APP_ROOT,
    CONSTANTS,
    ENTRY,
    FILE_INFO,
    FIXED,
    ITEMS,
    KEYS,
    MAP,
    NONE,
    OPENS_INSIDE,
    Env,
    Facts,
    is_fixed,
)
from .nodes import Node

_FILE_INFO_TYPES = frozenset({"System.IO.FileInfo", "System.IO.DirectoryInfo"})
_EXACT_COMPARISONS = frozenset({"Ordinal", "OrdinalIgnoreCase"})


class CreatedFacts:
    def __init__(self, evaluator) -> None:
        self._evaluator = evaluator

    def facts(self, node: Node, env: Env, declared: str = "") -> Facts:
        """``new(...) { ... }``, ``[...]`` or ``{ ... }`` stored as ``declared``."""
        is_new = node.kind == "new"
        type_text = (node.text if is_new else "") or declared
        if type_text.endswith("[]") or not (type_text or is_new):
            listed = node.parts[1] if is_new else node
            return self._elements(listed.parts, env)
        return self._framework_object(node, env, type_text)

    def _framework_object(self, node: Node, env: Env, type_text: str) -> Facts:
        created = self._evaluator.program.framework(type_text)
        if created in vocabulary.PLAIN_VALUE_TYPES:
            return FIXED
        if created in _FILE_INFO_TYPES:
            return self._file_info(node, env)
        if created in vocabulary.MAP_TYPES:
            return self._map(node, env)
        if created in vocabulary.SEQUENCE_TYPES:
            return self._sequence(node, env)
        return NONE

    def _elements(self, parts: Iterable[Node], env: Env) -> Facts:
        fixed = all(self._evaluator.fixed(part, env) for part in parts)
        return CONSTANTS if fixed else NONE

    def _file_info(self, node: Node, env: Env) -> Facts:
        arguments = node.parts[0].parts if node.kind == "new" else ()
        if len(arguments) != 1:
            return frozenset({FILE_INFO})
        path = self._evaluator.known(arguments[0], env)
        facts = frozenset({FILE_INFO}) | (path & {APP_ROOT})
        return facts | {ENTRY} if OPENS_INSIDE in path else facts

    def _sequence(self, node: Node, env: Env) -> Facts:
        if node.kind != "new":
            return self._elements(node.parts, env)
        return self._elements(node.parts[1].parts, env) & self._copied(node, env)

    def _map(self, node: Node, env: Env) -> Facts:
        rows = node.parts[1].parts if node.kind == "new" else node.parts
        if not all(row.kind == "pair" and len(row.parts) == 2 for row in rows):
            return NONE
        facts = {MAP}
        if all(self._evaluator.fixed(row.parts[0], env) for row in rows):
            facts.add(KEYS)
        if all(self._evaluator.fixed(row.parts[1], env) for row in rows):
            facts.add(ITEMS)
        allowed = self._copied(node, env) if node.kind == "new" else CONSTANTS | {MAP}
        return frozenset(facts) & allowed

    def _copied(self, node: Node, env: Env) -> Facts:
        """What constructor arguments allow: a size, a comparer or constants."""
        allowed = CONSTANTS | {MAP}
        for argument in node.parts[0].parts:
            if self._is_exact_comparer(argument):
                continue
            facts = self._evaluator.known(argument, env)
            if not facts.isdisjoint(CONSTANTS):
                allowed = allowed & (facts | {MAP})
            elif argument.kind != "literal":
                allowed = allowed - {KEYS}
                if not is_fixed(facts):
                    return NONE
        return allowed

    def compare_exactly(self, comparers: Iterable[Node]) -> bool:
        return all(self._is_exact_comparer(node) for node in comparers)

    def _is_exact_comparer(self, node: Node) -> bool:
        if node.kind == "named":
            return self._is_exact_comparer(node.parts[0])
        return (
            node.kind == "member"
            and node.text in _EXACT_COMPARISONS
            and self._evaluator.type_of(node.parts[0])
            in vocabulary.CONSTANT_OPTION_TYPES
        )
