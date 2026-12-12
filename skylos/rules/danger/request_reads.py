"""Repeated reads of one field of a parsed web request.

``if request.args["sort"] not in ALLOWED: abort(400)`` checks the same value a
later ``request.args["sort"]`` returns. That holds only for the parsed query,
form, cookie and header mappings, which the frameworks make immutable, and only
while the function leaves ``request`` alone.
"""

from __future__ import annotations

import ast

_REQUEST = "request"
# Flask and Werkzeug, then Django, then Starlette and FastAPI.
_IMMUTABLE_FIELDS = frozenset(
    {
        "args",
        "form",
        "values",
        "cookies",
        "headers",
        "GET",
        "POST",
        "COOKIES",
        "query_params",
        "path_params",
    }
)
_WRITING_METHODS = frozenset(
    {
        "add",
        "appendlist",
        "clear",
        "pop",
        "popitem",
        "setdefault",
        "setlist",
        "setlistdefault",
        "update",
        "__delitem__",
        "__setitem__",
        "__setattr__",
    }
)


def _field(node: ast.AST) -> str | None:
    if (
        isinstance(node, ast.Attribute)
        and node.attr in _IMMUTABLE_FIELDS
        and isinstance(node.value, ast.Name)
        and node.value.id == _REQUEST
    ):
        return node.attr
    return None


def _split(node: ast.AST) -> tuple[str, str, ast.AST | None] | None:
    """``(field, key, default)`` of ``request.args["k"]`` or
    ``request.args.get("k", default)``."""
    if isinstance(node, ast.Subscript):
        container, key, default = node.value, node.slice, None
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and not node.keywords
        and 1 <= len(node.args) <= 2
    ):
        container, key = node.func.value, node.args[0]
        default = node.args[1] if len(node.args) == 2 else None
    else:
        return None
    field = _field(container)
    if field is None or not isinstance(key, ast.Constant) or not isinstance(key.value, str):
        return None
    return field, key.value, default


def request_text_read(node: ast.AST) -> tuple[ast.Name, ast.AST | None] | None:
    """``(request, default)`` when ``node`` reads a field that Flask keeps as
    text, such as ``request.args.get("name", "home")``."""
    parts = _split(node)
    if parts is None or parts[0] not in {"args", "form", "values", "cookies", "headers"}:
        return None
    container = node.value if isinstance(node, ast.Subscript) else node.func.value
    return container.value, parts[2]


def request_read_key(node: ast.AST) -> str | None:
    parts = _split(node)
    return None if parts is None else f"{parts[0]}:{parts[1]}"


def request_read_default(node: ast.AST) -> ast.AST | None:
    parts = _split(node)
    return None if parts is None else parts[2]


def _is_request_write_target(node: ast.AST) -> bool:
    """``request`` itself, or a part of one of its parsed mappings."""
    while isinstance(node, (ast.Attribute, ast.Subscript)):
        if _field(node) is not None:
            return True
        node = node.value
        if isinstance(node, ast.Name):
            return False
    return isinstance(node, ast.Name) and node.id == _REQUEST


def _call_writes_request(call: ast.Call) -> bool:
    target = call.func
    if isinstance(target, ast.Attribute):
        return target.attr in _WRITING_METHODS and _is_request_write_target(target.value)
    return (
        isinstance(target, ast.Name)
        and target.id in {"setattr", "delattr"}
        and bool(call.args)
        and _is_request_write_target(call.args[0])
    )


def writes_request(func: ast.AST) -> bool:
    """Something in ``func`` rebinds ``request`` or writes to a parsed field.
    ``request.session["k"] = v`` does neither."""
    for node in ast.walk(func):
        if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)):
            if not isinstance(node.ctx, ast.Load) and _is_request_write_target(node):
                return True
        elif isinstance(node, ast.Call) and _call_writes_request(node):
            return True
    return False
