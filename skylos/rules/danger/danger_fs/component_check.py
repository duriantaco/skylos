"""Describe an observed POSIX component check without changing path trust."""

import ast


def _checks_separator(term, name):
    match term:
        case ast.Compare(
            left=ast.Constant(value="/"),
            ops=[ast.In()],
            comparators=[ast.Name(id=target)],
        ):
            return target == name
    return False


def _rejected_names(term, name):
    match term:
        case ast.UnaryOp(op=ast.Not(), operand=ast.Name(id=target)) if target == name:
            return {""}
        case ast.Compare(left=ast.Name(id=target), ops=[op], comparators=[other]) if (
            target == name
        ):
            if isinstance(op, ast.Eq) and isinstance(other, ast.Constant):
                return {other.value}
            if (
                isinstance(op, ast.In)
                and isinstance(other, (ast.Tuple, ast.List, ast.Set))
                and all(isinstance(item, ast.Constant) for item in other.elts)
            ):
                return {item.value for item in other.elts}
    return set()


def _component_guard(function):
    if not isinstance(function, ast.FunctionDef) or function.decorator_list:
        return None
    args = function.args
    positional = args.posonlyargs + args.args
    if len(positional) != 1 or args.vararg or args.kwarg or args.kwonlyargs:
        return None
    name = positional[0].arg
    body = function.body
    if ast.get_docstring(function, clean=False) is not None:
        body = body[1:]
    match body:
        case [
            ast.If(
                test=ast.BoolOp(op=ast.Or(), values=terms),
                body=[ast.Raise()],
                orelse=[],
            ) as guard,
            ast.Return(value=ast.Name(id=returned)),
        ] if returned == name:
            if not any(_checks_separator(term, name) for term in terms):
                return None
            rejected = set()
            for term in terms:
                rejected.update(_rejected_names(term, name))
            if {"", ".", ".."} <= rejected and not any(
                isinstance(node, ast.NamedExpr) for node in ast.walk(guard.test)
            ):
                return guard
    return None


def _checked_call(unit, scope, operand, visible_binds):
    source = operand
    if isinstance(source, ast.Name):
        binds = visible_binds(unit, scope, scope.binds.get(source.id, ()), source)
        if len(binds) != 1 or binds[0].kind != "assign" or not binds[0].top_level:
            return None
        source = binds[0].value
    if not isinstance(source, ast.Call) or not isinstance(source.func, ast.Name):
        return None
    if (
        len(source.args) != 1
        or source.keywords
        or isinstance(source.args[0], ast.Starred)
    ):
        return None
    return source


def component_observation(unit, scope, operand, visible_binds):
    """Match only the call supplying this operand, never a nearby check."""
    source = _checked_call(unit, scope, operand, visible_binds)
    if source is None:
        return None
    binding = unit.lookup(scope, source.func.id)
    if not binding or len(binding[1]) != 1 or unit.star_import:
        return None
    definition = binding[1][0]
    if definition.kind != "def" or not definition.top_level:
        return None
    guard = _component_guard(definition.node)
    if guard is None:
        return None
    dynamic, rebound = unit.rebinding()
    if dynamic or source.func.id in rebound:
        return None
    return {
        "status": "unverified",
        "check": "posix_filename_component",
        "steps": [
            f"{unit.rel}:{guard.lineno} checks for empty names, dot entries and slashes",
            f"{unit.rel}:{source.lineno} uses the returned name",
        ],
    }
