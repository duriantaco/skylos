"""What a decorator such as ``@app.entrypoint`` does with its function.

The library behind ``app`` receives the function and may call it later, so a
function that only its decorator uses is not dead. A decorator that only
wraps, such as ``@cache.memoize``, says nothing about who calls the function.
"""

from __future__ import annotations

import ast
from collections import defaultdict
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


class DecoratorOwners:
    """Finds where the object in ``@object.method`` comes from.

    ``origin(node)`` gives the dotted import path of a name or attribute."""

    def __init__(self, tree: ast.Module, origin: Callable[[ast.AST], str | None]):
        self._origin = origin
        self._values: dict[str, list[ast.expr | None]] = defaultdict(list)
        self._parameters: dict[int, frozenset[str]] = {}
        self._read(tree, frozenset())

    def _read(self, parent: ast.AST, parameters: frozenset[str]) -> None:
        pending = [(parent, parameters)]
        while pending:
            node, names = pending.pop()
            for target, value in _assignments(node):
                self._values[target].append(value)
            if isinstance(node, _FUNCTION_NODES):
                self._parameters[id(node)] = names
                arguments = node.args
                names = names | {
                    argument.arg
                    for argument in (
                        *arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs
                    )
                }  # fmt: skip
            pending.extend((child, names) for child in ast.iter_child_nodes(node))

    def sources(self, root: str, function: ast.AST) -> list[str | None]:
        """The import path of every value that ``root`` may hold, ``None`` for
        a value that the file does not explain; empty for any other name."""
        if root in self._parameters.get(id(function), ()):
            return [None]
        return [self._source(value, _MAX_HOPS) for value in self._values.get(root, ())]

    def _source(self, value: ast.expr | None, hops: int) -> str | None:
        maker = _maker(value)
        if maker is None or not hops:
            return None
        if path := self._origin(maker):
            return path
        root = maker
        while isinstance(root, ast.Attribute):
            root = root.value
        values = self._values.get(root.id, ()) if isinstance(root, ast.Name) else ()
        return self._source(values[0], hops - 1) if len(values) == 1 else None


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
