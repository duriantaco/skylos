"""Rust functions of the project that escape HTML by hand.

``fn esc(s: &str) -> String { s.replace('&', "&amp;").replace('<', "&lt;") ... }``
returns its one parameter with every markup character replaced by an entity.
CodeQL's Rust XSS query trusts any call whose name contains ``escape`` or
``encode``; here the body has to show it: ``&``, ``<``, ``>``, ``"`` and
``'`` are each replaced, and no replacement puts one of ``<>"'`` back.
"""

from __future__ import annotations

from collections.abc import Callable

from ._security_bindings import use_bindings
from .value_types import TYPE_ITEMS

_MARKUP = frozenset("&<>\"'")
_REINTRODUCED = frozenset("<>\"'")
_PASS_THROUGH = frozenset({"as_str", "clone", "to_owned", "to_string"})
_STANDARD_STRING = frozenset({"std::string::String", "alloc::string::String"})
_STANDARD_STR = frozenset({"std::primitive::str", "core::primitive::str"})
_COMMENTS = frozenset({"line_comment", "block_comment"})
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", "'": "'", '"': '"'}


def escapes_markup(function, text: Callable, extensions: frozenset[str]) -> bool:
    """``function`` is a ``function_item`` that returns its only parameter
    with every markup character replaced by an entity."""
    parameter = _only_parameter(function)
    returned = _returned(function.child_by_field_name("body"))
    if parameter is None or returned is None:
        return False
    pattern = parameter.child_by_field_name("pattern")
    if pattern is None or pattern.type != "identifier":
        return False
    steps = _replacements(returned, text(pattern), text, extensions)
    if steps is None:
        return False
    left = set(_MARKUP)
    for pattern, replacement in steps:
        if pattern is None or replacement is None or set(replacement) & _REINTRODUCED:
            return False
        if len(pattern) == 1:
            left.discard(pattern)
    return not left and _standard_text(
        function, parameter.child_by_field_name("type"), text
    )


def _only_parameter(function):
    parameters = function.child_by_field_name("parameters")
    if parameters is None:
        return None
    named = [p for p in parameters.named_children if p.type not in _COMMENTS]
    if len(named) != 1 or named[0].type != "parameter":
        return None
    return named[0]


def _standard_text(function, kind, text) -> bool:
    """A replace method on a custom type need not perform a replacement."""
    if kind is None:
        return False
    if kind.type == "reference_type":
        kind = kind.child_by_field_name("type")
    name = text(kind)
    if name.startswith("::"):
        return name[2:] in _STANDARD_STRING | _STANDARD_STR
    if name in _STANDARD_STRING | _STANDARD_STR:
        return not _shadowed_type(function, name.split("::", 1)[0], text)
    return name in {"str", "String"} and not _shadowed_type(function, name, text)


def _shadowed_type(function, name, text) -> bool:
    scope = function
    while scope is not None:
        parameters = scope.child_by_field_name("type_parameters")
        if parameters is not None and any(
            text(param.child_by_field_name("name")) == name
            for param in parameters.named_children
        ):
            return True
        if scope.type in {"source_file", "declaration_list", "block"} and any(
            _binds_type(child, name, text) for child in scope.named_children
        ):
            return True
        if scope.type == "declaration_list" and scope.parent.type == "mod_item":
            break
        scope = scope.parent
    return False


def _binds_type(node, name, text) -> bool:
    if node.type == "use_declaration":
        return any(
            alias == "*"
            or (
                alias == name
                and path.lstrip(":") not in _STANDARD_STRING | _STANDARD_STR
            )
            for alias, path in use_bindings(node, text)
        )
    return (
        node.type
        in TYPE_ITEMS
        | {"mod_item", "type_item", "trait_item", "extern_crate_declaration"}
        and text(node.child_by_field_name("name")) == name
    )


def _returned(body):
    """The expression a body consisting of one tail or ``return`` yields."""
    if body is None:
        return None
    named = [child for child in body.named_children if child.type not in _COMMENTS]
    if len(named) != 1:
        return None
    node = named[0]
    if node.type == "expression_statement":
        node = node.named_children[0] if node.named_children else None
        if node is None or node.type != "return_expression":
            return None
    if node.type == "return_expression":
        node = node.named_children[0] if node.named_children else None
    return node


def string_extensions(functions, text) -> frozenset[str]:
    """Local traits can resolve a method before deref finds the str method."""
    return frozenset(
        name
        for name in _PASS_THROUGH | {"replace"}
        for _, impl in functions.get(name, ())
        if impl is not None and _extends_string(impl, text)
    )


def _extends_string(impl, text) -> bool:
    if impl.type != "impl_item" or impl.child_by_field_name("trait") is None:
        return False
    receiver = impl.child_by_field_name("type")
    while receiver is not None and receiver.type == "reference_type":
        receiver = receiver.child_by_field_name("type")
    name = text(receiver).removeprefix("::")
    if name in _STANDARD_STRING | _STANDARD_STR | {"str", "String"}:
        return True
    parameters = impl.child_by_field_name("type_parameters")
    return parameters is not None and any(
        text(param.child_by_field_name("name")) == name
        for param in parameters.named_children
    )


def _replacements(
    node, parameter: str, text, extensions: frozenset[str]
) -> list | None:
    """``(pattern, replacement)`` texts of a ``.replace`` chain on the
    parameter, in the order they run; ``None`` for any other expression."""
    steps = []
    while node is not None and node.type == "call_expression":
        callee = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if callee is None or callee.type != "field_expression" or arguments is None:
            return None
        method = text(callee.child_by_field_name("field"))
        if method in extensions:
            return None
        values = [a for a in arguments.named_children if a.type not in _COMMENTS]
        if method == "replace" and len(values) == 2:
            steps.append((_literal(values[0], text), _literal(values[1], text)))
        elif method not in _PASS_THROUGH or values:
            return None
        node = callee.child_by_field_name("value")
    if node is None or node.type != "identifier" or text(node) != parameter:
        return None
    return list(reversed(steps))


def _literal(node, text) -> str | None:
    raw = text(node)
    if node.type in {"char_literal", "string_literal"} and len(raw) >= 2:
        return _unescaped(raw[1:-1])
    if node.type == "raw_string_literal":
        body = raw[1:].strip("#")
        return body[1:-1] if len(body) >= 2 else None
    return None


def _unescaped(body: str) -> str | None:
    out = []
    index = 0
    while index < len(body):
        char = body[index]
        if char != "\\":
            out.append(char)
            index += 1
            continue
        escape = body[index + 1 : index + 2]
        if escape in _ESCAPES:
            out.append(_ESCAPES[escape])
            index += 2
        elif escape == "u" and body[index + 2 : index + 3] == "{":
            end = body.find("}", index)
            if end < 0:
                return None
            try:
                out.append(chr(int(body[index + 3 : end], 16)))
            except ValueError:
                return None
            index = end + 1
        else:
            return None
    return "".join(out)
