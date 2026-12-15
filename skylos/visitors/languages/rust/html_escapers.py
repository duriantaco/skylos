"""Rust functions of the project that escape HTML by hand.

``fn esc(s: &str) -> String { s.replace('&', "&amp;").replace('<', "&lt;") ... }``
returns its one parameter with every markup character replaced by an entity.
CodeQL's Rust XSS query trusts any call whose name contains ``escape`` or
``encode``; here the body has to show it: ``&``, ``<``, ``>``, ``"`` and
``'`` are each replaced, and no replacement puts one of ``<>"'`` back.
"""

from __future__ import annotations

from collections.abc import Callable

_MARKUP = frozenset("&<>\"'")
_REINTRODUCED = frozenset("<>\"'")
_PASS_THROUGH = frozenset({"as_ref", "as_str", "clone", "into", "to_owned", "to_string"})
_COMMENTS = frozenset({"line_comment", "block_comment"})
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", "'": "'", '"': '"'}


def escapes_markup(function, text: Callable) -> bool:
    """``function`` is a ``function_item`` that returns its only parameter
    with every markup character replaced by an entity."""
    parameter = _only_parameter(function, text)
    returned = _returned(function.child_by_field_name("body"))
    if parameter is None or returned is None:
        return False
    steps = _replacements(returned, parameter, text)
    if steps is None:
        return False
    left = set(_MARKUP)
    for pattern, replacement in steps:
        if replacement is None or set(replacement) & _REINTRODUCED:
            return False
        if pattern is not None and len(pattern) == 1:
            left.discard(pattern)
    return not left


def _only_parameter(function, text) -> str | None:
    parameters = function.child_by_field_name("parameters")
    if parameters is None:
        return None
    named = [p for p in parameters.named_children if p.type not in _COMMENTS]
    if len(named) != 1 or named[0].type != "parameter":
        return None
    pattern = named[0].child_by_field_name("pattern")
    if pattern is None or pattern.type != "identifier":
        return None
    return text(pattern)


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


def _replacements(node, parameter: str, text) -> list | None:
    """``(pattern, replacement)`` texts of a ``.replace`` chain on the
    parameter, in the order they run; ``None`` for any other expression."""
    steps = []
    while node is not None and node.type == "call_expression":
        callee = node.child_by_field_name("function")
        arguments = node.child_by_field_name("arguments")
        if callee is None or callee.type != "field_expression" or arguments is None:
            return None
        method = text(callee.child_by_field_name("field"))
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
            try:
                out.append(chr(int(body[index + 3 : end], 16)))
            except ValueError:
                return None
            index = end + 1
        else:
            return None
    return "".join(out)
