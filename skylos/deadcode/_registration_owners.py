"""What a decorator such as ``@app.entrypoint`` does with its function.

The library behind ``app`` receives the function and may call it later, so a
function that only its decorator uses is not dead. A decorator that only
wraps, such as ``@cache.memoize``, says nothing about who calls the function.
"""

from __future__ import annotations

import ast
from collections.abc import Callable

from skylos.deadcode._registration_common import (
    _FUNCTION_NODES,
    _child_stmt_blocks,
    _non_leaf_children,
)

_SCOPE_NODES = (*_FUNCTION_NODES, ast.ClassDef, ast.Lambda)
_ASSIGN_NODES = (ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.With, ast.AsyncWith)
_SKIP_READ_NODES = (ast.Import, ast.ImportFrom)


def _has_decorated_descendant(node: ast.AST) -> bool:
    stack: list[ast.stmt] = list(getattr(node, "body", ()))
    while stack:
        stmt = stack.pop()
        if isinstance(stmt, (*_FUNCTION_NODES, ast.ClassDef)) and stmt.decorator_list:
            return True
        for block in _child_stmt_blocks(stmt):
            stack.extend(block)
    return False

_WRAPPER_WORDS = frozenset(
    """
    allow atomic auth cache cached capture catch check classmethod contextmanager count
    decorator deprecated doc exempt expect final handle_exceptions inject
    instrument jit limit limits lock log logged login marshal measure memo
    memoize memoized njit observe override overload patch permission permissions
    profile property rate ratelimit reify require required requires response
    retry span staticmethod synchronized throttle time timed timeit timeout trace traced
    transaction transactional validate with wrap wrapper wraps
    """.split()
)
_MAX_HOPS = 6


def only_wraps(name: str) -> bool:
    """Whether the name of a decorator says that it returns a wrapper."""
    words = name.lower().split("_")
    return bool(_WRAPPER_WORDS.intersection(words)) or name.lower().endswith("property")


class _Bindings:
    def __init__(self, parent: _Bindings | None = None, *, class_body=False):
        self.parent = parent
        self.class_body = class_body
        self.values: dict[str, list[ast.expr | None]] = {}

    def lookup(self, name: str) -> _Bindings | None:
        scope = self
        while scope is not None and name not in scope.values:
            scope = scope.parent
        return scope

    def child(self, node) -> _Bindings:
        # Decorators run in the class body, but method bodies do not close over it.
        return _Bindings(
            self.parent if self.class_body else self,
            class_body=isinstance(node, ast.ClassDef),
        )


class DecoratorOwners:
    """Find the bindings visible where each decorator is evaluated."""

    def __init__(self, tree: ast.Module, origin: Callable[[ast.AST], str | None]):
        self._tree = tree
        self._origin = origin
        self._module = _Bindings()
        self._decorators: dict[ast.AST, _Bindings] = {}
        self._nested_loaded = False
        self._read_module(tree)

    def module_bound_names(self):
        return self._module.values.keys()

    def _read_module(self, tree: ast.Module) -> None:
        pending: list[ast.AST] = [tree]
        while pending:
            node = pending.pop()
            if isinstance(node, _SCOPE_NODES) or isinstance(node, _SKIP_READ_NODES):
                continue
            if isinstance(node, _ASSIGN_NODES):
                for target, value in _assignments(node):
                    self._module.values.setdefault(target, []).append(value)
            pending.extend(_non_leaf_children(node))

    def _record_nested_binding(self, node: ast.AST, scope: _Bindings) -> None:
        if isinstance(node, ast.arg):
            scope.values.setdefault(node.arg, []).append(None)
            return
        if isinstance(node, _ASSIGN_NODES):
            for target, value in _assignments(node):
                scope.values.setdefault(target, []).append(value)

    def _visit_scope_node(
        self,
        node: ast.AST,
        scope: _Bindings,
        pending: list[tuple[ast.AST, _Bindings]],
    ) -> None:
        if getattr(node, "decorator_list", None):
            self._decorators[node] = scope
        if isinstance(node, ast.Lambda) or not _has_decorated_descendant(node):
            return
        child_scope = scope.child(node)
        pending.extend((child, child_scope) for child in _non_leaf_children(node))

    def _ensure_nested_scopes(self) -> None:
        if self._nested_loaded:
            return
        self._nested_loaded = True
        pending: list[tuple[ast.AST, _Bindings]] = [
            (child, self._module) for child in _non_leaf_children(self._tree)
        ]
        while pending:
            node, scope = pending.pop()
            if isinstance(node, _SKIP_READ_NODES):
                continue
            if isinstance(node, _SCOPE_NODES):
                self._visit_scope_node(node, scope, pending)
                continue
            if scope is not self._module:
                self._record_nested_binding(node, scope)
            pending.extend((child, scope) for child in _non_leaf_children(node))

    def sources(self, root: str, function: ast.AST) -> list[str | None]:
        """Follow aliases from the scope in which each assignment happened."""
        if function is not self._tree:
            self._ensure_nested_scopes()
        scope = self._decorators.get(function, self._module).lookup(root)
        if scope is None:
            return []
        return [self._source(value, scope, _MAX_HOPS) for value in scope.values[root]]

    def _source(
        self, value: ast.expr | None, scope: _Bindings, hops: int
    ) -> str | None:
        maker = _maker(value)
        if maker is None or not hops:
            return None
        root = maker
        while isinstance(root, ast.Attribute):
            root = root.value
        owner = scope.lookup(root.id) if isinstance(root, ast.Name) else None
        if owner is None:
            return self._origin(maker)
        values = owner.values[root.id]
        return self._source(values[0], owner, hops - 1) if len(values) == 1 else None


def _maker(value: ast.expr | None) -> ast.expr | None:
    """``Client`` in ``await Client("x").start()``."""
    while isinstance(value, (ast.Await, ast.Call)) or (
        isinstance(value, ast.Attribute) and isinstance(value.value, ast.Call)
    ):
        value = value.func if isinstance(value, ast.Call) else value.value
    return value


def _assignments(node: ast.AST) -> list[tuple[str, ast.expr]]:
    pairs: list[tuple[ast.AST | None, ast.expr | None]] = []
    if isinstance(node, ast.Assign):
        pairs = [(target, node.value) for target in node.targets]
    elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
        pairs = [(node.target, node.value)]
    elif isinstance(node, (ast.With, ast.AsyncWith)):
        pairs = [(item.optional_vars, item.context_expr) for item in node.items]
    return [
        (target.id, value)
        for target, value in pairs
        if isinstance(target, ast.Name) and value is not None
    ]
