"""Names spelled in Python source, attributed to the body that spells them."""

from __future__ import annotations

import ast
import re
from collections import Counter, defaultdict

from skylos.deadcode._reachability_bindings import FUNCTION_NODES, ModuleInfo
from skylos.deadcode._reachability_graph import SourceIndex


class NameSpellings:
    """Names spelled in source, grouped by the function body that holds them.

    Decorators, defaults and annotations run where the ``def`` statement runs,
    so they belong to the enclosing body. ``None`` owns module and class level
    code and functions the index does not track.

    Only spellings that can select a method count. A bare name is a variable,
    except directly in a class body, where it can be one of the class's own
    methods. A docstring selects nothing unless it holds doctest examples.
    """

    def __init__(self) -> None:
        self.by_owner: dict[str | None, Counter[str]] = defaultdict(Counter)
        self.children: dict[str, set[str]] = defaultdict(set)

    @classmethod
    def collect(cls, index: SourceIndex) -> NameSpellings:
        spellings = cls()
        for module in index.modules.values():
            pending: list[tuple[ast.AST, str | None, bool]] = [
                (module.tree, None, False)
            ]
            while pending:
                node, owner, in_class = pending.pop()
                if _is_description(node):
                    continue
                spellings._record(node, owner, in_class)
                key = _tracked_function_key(index, module, node)
                if key is not None and owner is not None:
                    spellings.children[owner].add(key)
                body, body_in_class = _own_body(node, in_class)
                pending.extend(
                    (child, owner if key is None else key, body_in_class)
                    if id(child) in body
                    else (child, owner, in_class)
                    for child in ast.iter_child_nodes(node)
                )
        return spellings

    def _record(self, node: ast.AST, owner: str | None, in_class: bool) -> None:
        if isinstance(node, ast.Attribute):
            self.by_owner[owner][node.attr] += 1
        elif isinstance(node, ast.Name):
            if in_class and isinstance(node.ctx, ast.Load):
                self.by_owner[owner][node.id] += 1
        elif (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and len(node.value) <= 65_536
        ):
            self.by_owner[owner].update(re.findall(r"\w+", node.value))

    def silence(self, key: str, live: Counter[str], silenced: set[str]) -> None:
        """Drop the spellings of a body that cannot run, nested bodies included."""
        pending = [key]
        while pending:
            owner = pending.pop()
            if owner in silenced:
                continue
            silenced.add(owner)
            live.subtract(self.by_owner.get(owner, Counter()))
            pending.extend(self.children.get(owner, ()))


def _is_description(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
        and ">>>" not in node.value.value
    )


def _own_body(node: ast.AST, in_class: bool) -> tuple[set[int], bool]:
    """The children that run in a scope of their own, and whether it is a class."""
    if isinstance(node, ast.ClassDef):
        return {id(statement) for statement in node.body}, True
    if isinstance(node, FUNCTION_NODES):
        return {id(statement) for statement in node.body}, False
    if isinstance(node, ast.Lambda):
        return {id(node.body)}, False
    return set(), in_class


def _tracked_function_key(
    index: SourceIndex, module: ModuleInfo, node: ast.AST
) -> str | None:
    if not isinstance(node, FUNCTION_NODES):
        return None
    key = index.by_location.get((module.path, node.lineno))
    if key is None or index.candidates[key].simple_name != node.name:
        return None
    return key
