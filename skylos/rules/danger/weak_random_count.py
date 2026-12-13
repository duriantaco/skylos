"""SKY-D250: a weak random value that only sets how many secure draws are made.

``range(random.randint(10, 14))`` driving a loop that calls ``secrets``,
``os.urandom`` or ``SystemRandom`` on every pass decides the length of a
password or token, not any of its characters. Such a value is not reported
when every read of it is that loop count (or an ``is None`` default check)
and the loop variable is never read. Once the value, or the loop index,
also reaches the result, the usual D250 flow decides.
"""

from __future__ import annotations

import ast
from typing import Callable

Resolver = Callable[[ast.AST], "str | None"]

_COUNT_ARITHMETIC = (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv)
_SYSTEM_RANDOM = frozenset({"random.SystemRandom", "secrets.SystemRandom"})
_RANGE = "range"


def _parent(node: ast.AST) -> ast.AST | None:
    return getattr(node, "parent", None)


def _climb_count_arithmetic(node: ast.AST) -> ast.AST:
    current = node
    while True:
        parent = _parent(current)
        if isinstance(parent, ast.BinOp) and isinstance(parent.op, _COUNT_ARITHMETIC):
            current = parent
        elif isinstance(parent, ast.UnaryOp) and isinstance(parent.op, ast.USub):
            current = parent
        else:
            return current


def _binds_name(node: ast.AST, name: str) -> bool:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return node.name == name
    if isinstance(node, ast.Name):
        return node.id == name and not isinstance(node.ctx, ast.Load)
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return any(
            (alias.asname or alias.name.split(".", 1)[0]) == name
            for alias in node.names
        )
    return False


def _range_is_builtin(module: ast.AST) -> bool:
    cached = getattr(module, "_skylos_range_is_builtin", None)
    if cached is None:
        cached = not any(_binds_name(node, _RANGE) for node in ast.walk(module))
        module._skylos_range_is_builtin = cached
    return cached


def _is_builtin_range_call(call: ast.AST, module: ast.AST) -> bool:
    return (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id == _RANGE
        and not call.keywords
        and _range_is_builtin(module)
    )


def _comprehension_loop(owner: ast.comprehension):
    comp = _parent(owner)
    if not isinstance(comp, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        return None
    if len(comp.generators) != 1 or owner.ifs:
        return None
    return owner.target, [comp.elt]


def _loop_over(range_call: ast.Call):
    """The loop whose only iterable is ``range_call`` and the statements or
    element evaluated once per iteration, else None."""
    owner = _parent(range_call)
    if isinstance(owner, ast.For) and owner.iter is range_call:
        return owner.target, owner.body
    if isinstance(owner, ast.comprehension) and owner.iter is range_call:
        return _comprehension_loop(owner)
    return None


def _draws_secure_randomness(call: ast.Call, resolve: Resolver) -> bool:
    func = call.func
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Call):
        return resolve(func.value.func) in _SYSTEM_RANDOM
    resolved = resolve(func)
    if not resolved:
        return False
    return resolved == "os.urandom" or resolved.startswith("secrets.")


def _reads_any(parts: list[ast.AST], names: set[str]) -> bool:
    return any(
        isinstance(part, ast.Name)
        and isinstance(part.ctx, ast.Load)
        and part.id in names
        for part in parts
    )


def _counts_secure_draws(range_call: ast.Call, resolve: Resolver) -> bool:
    """``range_call`` drives a loop whose variable is never read and whose
    every iteration draws from a secure random source."""
    loop = _loop_over(range_call)
    if loop is None:
        return False
    target, body = loop
    counters = {item.id for item in ast.walk(target) if isinstance(item, ast.Name)}
    parts = [part for statement in body for part in ast.walk(statement)]
    if _reads_any(parts, counters):
        return False
    return any(
        isinstance(part, ast.Call) and _draws_secure_randomness(part, resolve)
        for part in parts
    )


def _only_counts_secure_draws(value: ast.AST, module, resolve: Resolver) -> bool:
    range_call = _parent(_climb_count_arithmetic(value))
    return _is_builtin_range_call(range_call, module) and _counts_secure_draws(
        range_call, resolve
    )


def _is_none_identity_check(load: ast.Name) -> bool:
    compare = _parent(load)
    if not isinstance(compare, ast.Compare) or len(compare.ops) != 1:
        return False
    if not isinstance(compare.ops[0], (ast.Is, ast.IsNot)):
        return False
    other = compare.comparators[0] if compare.left is load else compare.left
    return isinstance(other, ast.Constant) and other.value is None


def _declared_outside(function: ast.AST, name: str) -> bool:
    return any(
        isinstance(part, (ast.Global, ast.Nonlocal)) and name in part.names
        for part in ast.walk(function)
    )


def _bound_local_name(node: ast.AST, function: ast.AST) -> str | None:
    """The local name that alone receives ``node``'s value, else None."""
    statement = _parent(_climb_count_arithmetic(node))
    if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
        target = statement.targets[0]
    elif isinstance(statement, ast.AnnAssign):
        target = statement.target
    else:
        return None
    if not isinstance(target, ast.Name) or _declared_outside(function, target.id):
        return None
    return target.id


def _name_loads(function: ast.AST, name: str) -> list[ast.Name]:
    return [
        part
        for part in ast.walk(function)
        if isinstance(part, ast.Name)
        and isinstance(part.ctx, ast.Load)
        and part.id == name
    ]


def only_sizes_secure_draws(
    node: ast.Call, module: ast.AST, function: ast.AST, resolve: Resolver
) -> bool:
    """Every use of the value of ``node`` is the iteration count of a loop
    that draws from a secure random source on each pass. ``resolve`` maps a
    callee expression to its imported qualified name, or None."""
    if _only_counts_secure_draws(node, module, resolve):
        return True
    name = _bound_local_name(node, function)
    if name is None:
        return False
    counts = [
        load for load in _name_loads(function, name) if not _is_none_identity_check(load)
    ]
    return bool(counts) and all(
        _only_counts_secure_draws(load, module, resolve) for load in counts
    )
