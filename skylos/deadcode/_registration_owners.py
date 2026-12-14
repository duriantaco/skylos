"""What a decorator such as ``@app.entrypoint`` does with its function.

The library behind ``app`` receives the function and may call it later, so a
function that only its decorator uses is not dead. A decorator that only
wraps, such as ``@cache.memoize``, says nothing about who calls the function.
"""

from __future__ import annotations

import ast
from collections.abc import Callable

from skylos.deadcode._registration_common import _FUNCTION_NODES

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
        self._origin = origin
        self._module = _Bindings()
        self._decorators: dict[ast.AST, _Bindings] = {}
        self._read(tree)

    def _read(self, tree: ast.Module) -> None:
        pending = [(tree, self._module)]
        while pending:
            node, scope = pending.pop()
            if isinstance(node, (*_FUNCTION_NODES, ast.ClassDef, ast.Lambda)):
                if getattr(node, "decorator_list", None):
                    self._decorators[node] = scope
                scope = scope.child(node)
            if isinstance(node, ast.arg):
                scope.values.setdefault(node.arg, []).append(None)
            for target, value in _assignments(node):
                scope.values.setdefault(target, []).append(value)
            pending.extend((child, scope) for child in ast.iter_child_nodes(node))

    def sources(self, root: str, function: ast.AST) -> list[str | None]:
        """Follow aliases from the scope in which each assignment happened."""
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
