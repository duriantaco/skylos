"""Which parts of an expression can become its value.

``name or "index.html"`` is ``name`` whenever ``name`` is set, so a rule that
stops at the ``or`` misses the read behind it. Each branch comes with the tests
that must have held for it, so a check written inside the expression
(``name if name in ALLOWED else "index.html"``) still counts.
"""

from __future__ import annotations

import ast

_DISPLAYS = (ast.List, ast.Tuple, ast.Set)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.GeneratorExp)

# Methods whose result still holds the text or items of their receiver.
_READING_METHODS = frozenset(
    {
        "capitalize",
        "casefold",
        "copy",
        "decode",
        "encode",
        "expandtabs",
        "format",
        "get",
        "get_json",
        "getall",
        "getfirst",
        "getlist",
        "getvalue",
        "items",
        "json",
        "keys",
        "lower",
        "lstrip",
        "partition",
        "read",
        "readline",
        "readlines",
        "removeprefix",
        "removesuffix",
        "replace",
        "rpartition",
        "rsplit",
        "rstrip",
        "split",
        "splitlines",
        "strip",
        "to_dict",
        "upper",
        "values",
    }
)
# Calls whose result still holds the text or items of their arguments.
_KEEPING_CALLS = frozenset(
    {
        "dict",
        "enumerate",
        "filter",
        "fspath",
        "iter",
        "join",
        "list",
        "loads",
        "next",
        "reversed",
        "set",
        "sorted",
        "str",
        "tuple",
        "unquote",
        "zip",
    }
)

Branch = tuple[ast.AST, tuple[tuple[ast.AST, bool], ...]]


def value_branches(node: ast.AST) -> list[Branch] | None:
    """``(value, ((test, outcome), ...))`` for each operand that can be the
    result of ``node``, or None when ``node`` does not choose or hold values.

    ``x and y`` is ``x`` only when ``x`` is falsy, and an empty value carries
    nothing, so only the last ``and`` operand counts."""
    if isinstance(node, ast.IfExp):
        return [
            (node.body, ((node.test, True),)),
            (node.orelse, ((node.test, False),)),
        ]
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            *earlier, last = node.values
            return [(last, tuple((value, True) for value in earlier))]
        return [
            (value, tuple((earlier, False) for earlier in node.values[:index]))
            for index, value in enumerate(node.values)
        ]
    if isinstance(node, (ast.NamedExpr, ast.Starred)):
        return [(node.value, ())]
    if isinstance(node, _DISPLAYS):
        return [(item, ()) for item in node.elts]
    return None


def is_comprehension(node: ast.AST) -> bool:
    return isinstance(node, _COMPREHENSIONS)


def bound_names(target: ast.AST) -> list[str]:
    return [
        node.id
        for node in ast.walk(target)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store)
    ]


def paired_targets(target: ast.AST, value: ast.AST) -> list[tuple[ast.AST, ast.AST]]:
    """``a, b = x, y`` binds ``a`` to ``x`` and ``b`` to ``y``."""
    if (
        isinstance(target, (ast.Tuple, ast.List))
        and isinstance(value, (ast.Tuple, ast.List))
        and len(target.elts) == len(value.elts)
        and not any(
            isinstance(item, ast.Starred) for item in (*target.elts, *value.elts)
        )
    ):
        return [
            pair
            for item, part in zip(target.elts, value.elts)
            for pair in paired_targets(item, part)
        ]
    return [(target, value)]


def kept_operands(call: ast.Call) -> list[ast.AST]:
    """The receiver and arguments whose content ``call`` passes on. A call
    that is not known to pass content on (``db.find(user_id)``) has none."""
    func = call.func
    operands = []
    if isinstance(func, ast.Attribute):
        leaf = func.attr
        if leaf in _READING_METHODS:
            operands.append(func.value)
    elif isinstance(func, ast.Name):
        leaf = func.id
    else:
        return []
    if leaf in _KEEPING_CALLS:
        operands.extend(call.args)
    return operands


_LIST_ADDITIONS = frozenset({"append", "appendleft", "extend", "insert"})


def list_addition(node: ast.AST) -> tuple[str, list[ast.AST]] | None:
    """``parts.append(x)``: the list's name and what is put into it."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _LIST_ADDITIONS
        and isinstance(node.func.value, ast.Name)
        and node.args
    ):
        return node.func.value.id, [node.args[-1]]
    return None
