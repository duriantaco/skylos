"""Names spelled in Python source, attributed to the body that spells them."""

from __future__ import annotations

import ast
import re
from collections import Counter, defaultdict

from skylos.deadcode._reachability_bindings import (
    FUNCTION_NODES,
    FunctionNode,
    ModuleInfo,
    bound_names,
)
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
        self.delegations: Counter[str] = Counter()
        self.indirect_access = False
        self.children: dict[str, set[str]] = defaultdict(set)

    @classmethod
    def collect(cls, index: SourceIndex) -> NameSpellings:
        spellings = cls()
        for module in index.modules.values():
            methods: dict[str, FunctionNode] = {}
            receivers: dict[FunctionNode, str | None] = {}
            pending: list[tuple[ast.AST, str | None, bool]] = [
                (module.tree, None, False)
            ]
            while pending:
                node, owner, in_class = pending.pop()
                if _is_description(node):
                    continue
                spellings._record(node, owner, in_class)
                if (
                    isinstance(node, ast.Call)
                    and owner in methods
                    and _delegates(node, methods[owner], receivers)
                ):
                    spellings.delegations[owner] += 1
                key = _tracked_function_key(index, module, node)
                if key in index.method_classes:
                    methods[key] = node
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
        if isinstance(node, (ast.Attribute, ast.alias)):
            # operator.methodcaller and operator.attrgetter also dispatch names
            # read from data, potentially imported from a different module.
            name = node.attr if isinstance(node, ast.Attribute) else node.name
            if name in {"methodcaller", "attrgetter"}:
                self.indirect_access = True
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


def _delegates(
    call: ast.Call, method: FunctionNode, receivers: dict[FunctionNode, str | None]
) -> bool:
    target = call.func
    if not (
        isinstance(target, ast.Attribute)
        and target.attr == method.name
        and isinstance(target.value, ast.Attribute)
        and isinstance(target.value.value, ast.Name)
    ):
        return False
    if method not in receivers:
        positional = method.args.posonlyargs or method.args.args
        name = positional[0].arg if positional else None
        receivers[method] = None if name in bound_names(method.body).counts else name
    return target.value.value.id == receivers[method]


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
