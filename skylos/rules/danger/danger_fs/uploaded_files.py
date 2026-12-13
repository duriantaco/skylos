"""Objects that hold a file a client uploaded to a Flask or Quart view.

``upload.save(path)`` writes to ``path``, and ``upload.filename`` is the name
the client chose. Other objects with a ``save`` method, such as a model or an
image, are left alone."""

from __future__ import annotations

import ast

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_PICKS = frozenset({"get", "getlist", "items", "pop", "values"})
_MAX_STEPS = 4


def saved_path(call: ast.Call, func: ast.AST | None) -> ast.AST | None:
    """The path of ``upload.save(path)``, None for any other call."""
    if not isinstance(call.func, ast.Attribute) or call.func.attr != "save":
        return None
    named = {keyword.arg: keyword.value for keyword in call.keywords}
    path = call.args[0] if call.args else named.get("dst")
    if path is None or isinstance(path, ast.Starred):
        return None
    return path if _is_upload(call.func.value, func) else None


def _is_upload(node: ast.AST, func: ast.AST | None, steps: int = 0) -> bool:
    node = _collection(node)
    if isinstance(node, ast.Attribute):
        return node.attr == "files" and _is_request(node.value)
    if not isinstance(node, ast.Name) or func is None or steps >= _MAX_STEPS:
        return False
    if _is_parameter(node.id, func):
        return _reads_filename(node.id, func)
    sources = list(_bound_from(node.id, func))
    return bool(sources) and all(
        source is not None and _is_upload(source, func, steps + 1)
        for source in sources
    )


def _collection(node: ast.AST) -> ast.AST:
    """``request.files`` of ``request.files["a"]`` or ``await`` of a pick."""
    while True:
        if isinstance(node, (ast.Await, ast.Subscript)):
            node = node.value
        elif _picks(node):
            node = node.func.value
        else:
            return node


def _picks(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _PICKS
    )


def _is_request(node: ast.AST) -> bool:
    name = node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", None)
    return name == "request"


def _is_parameter(name: str, func: ast.AST) -> bool:
    if not isinstance(func, _FUNCTIONS):
        return False
    arguments = func.args
    named = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
    return any(argument.arg == name for argument in named)


def _reads_filename(name: str, func: ast.AST) -> bool:
    return any(
        isinstance(node, ast.Attribute)
        and node.attr == "filename"
        and isinstance(node.value, ast.Name)
        and node.value.id == name
        for node in ast.walk(func)
    )


def _bound_from(name: str, func: ast.AST):
    """What each binding of ``name`` takes its value from; None for a binding
    of another form."""
    for node in ast.walk(func):
        if isinstance(node, ast.Assign):
            pairs = [(target, node.value) for target in node.targets]
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            pairs = [(node.target, node.value)]
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            pairs = [(node.target, node.iter)]
        else:
            continue
        for target, value in pairs:
            if any(_stores(item, name) for item in ast.walk(target)):
                yield None if isinstance(node, ast.AugAssign) else value


def _stores(node: ast.AST, name: str) -> bool:
    is_name = isinstance(node, ast.Name) and node.id == name
    return is_name and isinstance(node.ctx, ast.Store)
