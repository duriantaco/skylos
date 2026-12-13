"""The text that a Python view sends to the browser as HTML.

Flask, Quart and Django send a returned or wrapped string as ``text/html``.
FastAPI and Ninja turn a returned string into JSON unless the route names
another response class, and a plain Starlette ``Response`` has no type."""

from __future__ import annotations

import ast
from dataclasses import dataclass

from skylos.rules.danger.route_parameter_types import route_parameter_types

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_TYPE_KEYWORDS = frozenset({"content_type", "media_type", "mimetype"})
_NOT_HTML_CLASSES = frozenset(
    {
        "FileResponse",
        "JSONResponse",
        "ORJSONResponse",
        "PlainTextResponse",
        "RedirectResponse",
        "StreamingResponse",
        "UJSONResponse",
    }
)
_MAX_WRAPPERS = 3


@dataclass(frozen=True, slots=True)
class _Factory:
    bodies: tuple[str, ...]
    types_at: tuple[int, ...] = ()
    headers_at: tuple[int, ...] = ()
    is_html: bool = True

    def body(self, call: ast.Call, named: dict) -> ast.AST | None:
        given = [named[name] for name in self.bodies if name in named]
        return next(iter([*call.args[:1], *given]), None)

    def content_types(self, call: ast.Call, named: dict) -> list[ast.AST]:
        """The types that the call names itself, else those in its headers."""
        types = [value for name, value in named.items() if name in _TYPE_KEYWORDS]
        types += _at(call, *self.types_at)
        types = [node for node in types if not _is_none(node)]
        if types:
            return types
        headers = _at(call, *self.headers_at)
        headers += [value for name, value in named.items() if name == "headers"]
        return [kind for node in headers for kind in _declared_types(node)]


def _at(call: ast.Call, *positions: int) -> list[ast.AST]:
    return [call.args[position] for position in positions if position < len(call.args)]


def _named_arguments(call: ast.Call) -> dict[str, ast.AST] | None:
    """The keyword arguments; None when ``*`` or ``**`` hides some of them."""
    named = {keyword.arg: keyword.value for keyword in call.keywords}
    is_unpacked = any(isinstance(arg, ast.Starred) for arg in call.args)
    return None if is_unpacked or None in named else named


_FLASK = _Factory(("response",), types_at=(3, 4), headers_at=(2,))
_MADE = _Factory((), headers_at=(2,))
_DJANGO = _Factory(("content",), types_at=(1,))
_HTML = _Factory(("content",), types_at=(3,), headers_at=(2,))
_UNTYPED = _Factory(("content",), types_at=(3,), headers_at=(2,), is_html=False)
_FACTORIES = {
    "aiohttp.web.Response": _Factory(("text", "body"), is_html=False),
    "django.http.HttpResponse": _DJANGO,
    "django.http.response.HttpResponse": _DJANGO,
    "fastapi.Response": _UNTYPED,
    "fastapi.responses.HTMLResponse": _HTML,
    "fastapi.responses.Response": _UNTYPED,
    "flask.Response": _FLASK,
    "flask.make_response": _MADE,
    "flask.wrappers.Response": _FLASK,
    "quart.Response": _FLASK,
    "quart.make_response": _MADE,
    "sanic.response.html": _Factory(("body",)),
    "starlette.responses.HTMLResponse": _HTML,
    "starlette.responses.Response": _UNTYPED,
}
FACTORY_NAMES = frozenset(name.rsplit(".", 1)[1] for name in _FACTORIES)


class HtmlResponses:
    def __init__(self, tree: ast.AST, resolve) -> None:
        """``resolve(call, func)`` gives the library function a call runs."""
        self._routes = route_parameter_types(tree)
        self._resolve = resolve

    def text(self, value: ast.AST, func: ast.AST | None) -> ast.AST | None:
        """What ``return value`` sends as HTML; None when it is sent as
        something else. A value of unknown use is given back as it is."""
        body = self._response_text(value, func)
        if body is not value:
            return body
        return None if self._serialized(func) else value

    def _response_text(self, value, func) -> ast.AST | None:
        for _ in range(_MAX_WRAPPERS):
            if isinstance(value, ast.Await):
                value = value.value
            if isinstance(value, ast.Tuple):
                body = self._of_tuple(value, func)
            elif isinstance(value, ast.Call):
                body = self._of_call(value, func)
            else:
                return value
            if body is value or body is None:
                return body
            value = body
        return value

    def _of_tuple(self, value: ast.Tuple, func) -> ast.AST | None:
        """Flask's ``return body, status, headers``."""
        if not 2 <= len(value.elts) <= 3 or not self._routes.converts_only(func):
            return value
        headers = value.elts[1:]
        return value.elts[0] if all(map(_may_be_html, headers)) else None

    def _of_call(self, call: ast.Call, func) -> ast.AST | None:
        factory = _FACTORIES.get(self._resolve(call, func) or "")
        named = _named_arguments(call)
        body = factory.body(call, named) if factory and named is not None else None
        if body is None:
            return call
        types = factory.content_types(call, named)
        is_html = all(map(_is_html_type, types)) if types else factory.is_html
        return body if is_html else None

    def _serialized(self, func) -> bool:
        """The framework turns a returned string into JSON or plain text."""
        if not isinstance(func, _FUNCTIONS):
            return False
        classes = self._routes.response_classes(func)
        if classes is None:
            return False
        names = [_last_name(node) for node in classes]
        return all(name is None or name in _NOT_HTML_CLASSES for name in names)


def possible_texts(value: ast.AST):
    """Every expression that may be the text of ``return value``, by form."""
    pending = [value]
    while pending:
        node = pending.pop()
        yield node
        if isinstance(node, ast.Await):
            pending.append(node.value)
        elif isinstance(node, ast.Tuple):
            pending.extend(node.elts[:1])
        elif isinstance(node, ast.Call):
            pending.extend(node.args[:1])
            pending.extend(keyword.value for keyword in node.keywords)


def type_is_replaced(func: ast.AST, name: str) -> bool:
    """``name.mimetype = "text/plain"``, or another type set in its headers."""
    return any(
        _owner(target) == name and not _is_html_type(value)
        for node in ast.walk(func)
        for target, value in _type_writes(node)
    )


def _owner(target: ast.AST) -> str | None:
    while isinstance(target, (ast.Attribute, ast.Subscript)):
        target = target.value
    return getattr(target, "id", None)


def _type_writes(node: ast.AST) -> list[tuple[ast.AST, ast.AST]]:
    if isinstance(node, ast.Assign):
        return [(target, node.value) for target in node.targets if _names_type(target)]
    is_pair = isinstance(node, ast.Call) and len(node.args) == 2
    if is_pair and _is_type_header(node.args[0]):
        return [(node.func, node.args[1])]
    return []


def _names_type(target: ast.AST) -> bool:
    if isinstance(target, ast.Attribute):
        return target.attr in _TYPE_KEYWORDS
    return isinstance(target, ast.Subscript) and _is_type_header(target.slice)


def _last_name(node: ast.AST | None) -> str | None:
    """``HTMLResponse`` of ``responses.HTMLResponse``, None for no class."""
    if node is None:
        return None
    return node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")


def _is_none(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _is_html_type(node: ast.AST) -> bool:
    text = node.value if isinstance(node, ast.Constant) else None
    if not isinstance(text, str):
        return False
    return text.split(";", 1)[0].strip().lower() == "text/html"


def _declared_types(headers: ast.AST) -> list[ast.AST]:
    """The values of ``Content-Type`` in a dict or a list of pairs."""
    pairs = []
    if isinstance(headers, ast.Dict):
        pairs = list(zip(headers.keys, headers.values))
    elif isinstance(headers, (ast.List, ast.Tuple)):
        pairs = [
            item.elts
            for item in headers.elts
            if isinstance(item, ast.Tuple) and len(item.elts) == 2
        ]
    return [value for key, value in pairs if _is_type_header(key)]


def _is_type_header(key: ast.AST | None) -> bool:
    text = key.value if isinstance(key, ast.Constant) else None
    return isinstance(text, str) and text.lower() == "content-type"


def _may_be_html(node: ast.AST) -> bool:
    return all(map(_is_html_type, _declared_types(node)))
