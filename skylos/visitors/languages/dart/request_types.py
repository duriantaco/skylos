"""Which names of a Dart file hold a request that the server received."""

from __future__ import annotations

import re
from collections import Counter

from .fixed_values import constant_text, descendants, first_child, text
from .value_syntax import receiver_of

SHELF, IO, SERVER = "shelf", "dart:io", "server"
_TYPES = {
    ("package:shelf/shelf.dart", "Request"): SHELF,
    ("dart:io", "HttpRequest"): IO,
    ("dart:io", "HttpServer"): SERVER,
}
_PATH_LIBRARY = "package:path/path.dart"
_STARTS = re.compile(r"\bHttpServer\.bind(?:Secure)?\(")
_ROUTE_VALUE = re.compile(r"<([^>|]+)(?:\|([^>]*))?>")
_ANY_PATH = frozenset({".*", ".+", "[^]*"})
# What a route lets through for one of its values.
SEGMENT, REST, LIMITED = "segment", "rest", "limited"


class _Import:
    def __init__(self, node):
        self.uri = _content(next(_of_type(node, "string_literal"), None))
        prefix = first_child(node, "identifier")
        self.prefix = "" if prefix is None else f"{text(prefix)}."
        self.rules = [
            (part.children[0].type, {text(c) for c in part.named_children})
            for part in node.children
            if part.type == "combinator"
        ]

    def shows(self, name):
        return all((name in names) == (kind == "show") for kind, names in self.rules)


def _content(node):
    """The text of a string without its quotes."""
    if node is None or not constant_text(node):
        return None
    return text(node).lstrip("r").strip("'\"")


def _of_type(node, kind):
    return (part for part in descendants(node) if part.type == kind)


def _written_type(node):
    """``shelf.Request`` for a parameter or variable of that type."""
    if first_child(node, "type_arguments") is not None:
        return ""
    return ".".join(text(c) for c in node.children if c.type == "type_identifier")


def _arguments(node):
    return [text_node(c) for c in node.named_children if c.type == "argument"]


def text_node(argument):
    """The expression of an argument that is a single node."""
    return argument.children[0] if len(argument.children) == 1 else argument


def _route_values(call):
    """What the values in a route such as ``'/users/<id>'`` can hold."""
    for node in _arguments(call):
        route = _content(node) if node.type == "string_literal" else None
        if route is not None and route.startswith("/") and "<" in route:
            return [
                (name, _allowed(pattern)) for name, pattern in _ROUTE_VALUE.findall(route)
            ]
    return []


def _allowed(pattern):
    if pattern in {"", "[^/]+"}:
        return SEGMENT
    return REST if pattern in _ANY_PATH else LIMITED


def _imported_types(imports, classes):
    """``{written type: kind}``"""
    types = {
        f"{found.prefix}{name}": kind
        for (uri, name), kind in _TYPES.items()
        for found in imports
        if found.uri == uri and found.shows(name) and name not in classes
    }
    if any(found.uri == "dart:html" and not found.prefix for found in imports):
        types.pop("HttpRequest", None)
    return types


class RequestTypes:
    """The request types, path functions and routes of one library."""

    def __init__(self, root, classes):
        imports = [_Import(n) for n in _of_type(root, "import_specification")]
        self.types = _imported_types(imports, classes)
        self.path_prefixes = {f.prefix for f in imports if f.uri == _PATH_LIBRARY}
        self.routed, self.route_values = self._routes(root)

    def _routes(self, root):
        """Route values by the function that handles them, and by their name."""
        handlers, values = {}, {}
        for node in _of_type(root, "arguments") if SHELF in self.types.values() else ():
            found = _route_values(node)
            for name, allowed in found:
                values.setdefault(name, set()).add(allowed)
            handler = self._handler(node) if found else None
            if handler is not None:
                handlers.setdefault(handler, []).append(found)
        return handlers, values

    @staticmethod
    def _handler(node):
        """The name of a function or the id of a closure that gets the values."""
        if node.parent.type == "annotation":
            following = node.parent.next_named_sibling
            while following is not None and following.type == "annotation":
                following = following.next_named_sibling
            signature = following and next(_of_type(following, "function_signature"), None)
            return signature and text(signature.child_by_field_name("name"))
        last = (_arguments(node) or [None])[-1]
        if last is None or last.type == "function_expression":
            return last and last.id
        return text(last).removeprefix("this.")

    def values_of(self, function, names):
        """``{parameter: what it can hold}`` of one function or closure."""
        key = function.id
        if function.type == "function_signature":
            key = text(function.child_by_field_name("name"))
        parameters = [
            _parameter_name(part)
            for part in _of_type(function, "formal_parameter")
            if function.type == "function_signature" or _belongs(part, function)
        ]
        routes = self.routed.get(key, ())
        if not routes or not parameters or parameters[0] not in names:
            return {}
        found = {}
        for route in routes:
            for parameter, (_name, allowed) in zip(parameters[1:], route):
                found.setdefault(parameter, set()).add(allowed)
        return found

    def requests(self, parts, declared):
        """``{name: kind}`` of the names that always hold a request."""
        if not self.types:
            return {}
        kinds = {}
        for node in parts:
            kind = self.types.get(_written_type(node))
            if kind is not None:
                kinds.setdefault(_declared_name(node), []).append(kind)
            elif _starts_server(node):
                kinds.setdefault(_declared_name(node), []).append(SERVER)
        servers = {name for name, found in kinds.items() if SERVER in found}
        for name in _received_by(parts, servers):
            kinds.setdefault(name, []).append(IO)
        return _certain(kinds, Counter(declared))


def _certain(kinds, declared):
    return {
        name: found[0]
        for name, found in kinds.items()
        if found[0] != SERVER and len(set(found)) == 1 and len(found) == declared[name]
    }


def _belongs(parameter, closure):
    node = parameter.parent
    while node is not None and node.type not in {
        "function_expression",
        "local_function_declaration",
    }:
        node = node.parent
    return node == closure


def _parameter_name(node):
    name = node.child_by_field_name("name") or first_child(node, "identifier")
    return text(name)


def _declared_name(node):
    if node.type == "formal_parameter":
        return _parameter_name(node)
    return text(node.child_by_field_name("name"))


def _starts_server(node):
    return node.type == "initialized_variable_definition" and any(
        _STARTS.search(text(value)) for value in node.children_by_field_name("value")
    )


def _received_by(parts, servers):
    """``request`` in ``for (request in server)`` and ``server.listen((request) ..)``."""
    for node in parts if servers else ():
        source, variable = _items_of(node)
        if source in servers and variable is not None and not _written_type(variable):
            yield _declared_name(variable)


def _items_of(node):
    """What a loop or closure runs over, and the node of its variable."""
    if node.type == "for_loop_parts":
        return text(node.child_by_field_name("value")), node
    if node.type != "function_expression":
        return None, None
    first = next(_of_type(node, "formal_parameter"), None)
    return "".join(map(text, receiver_of(node))), first
