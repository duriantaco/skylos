"""Shared tree-sitter helpers for Go tests and package declarations."""

from __future__ import annotations

import functools
import hashlib

_STRING_NODES = frozenset({"interpreted_string_literal", "raw_string_literal"})


def _digest(dump: str) -> str:
    return hashlib.sha256(dump.encode("utf-8", "surrogatepass")).hexdigest()


def _body_tokens(body) -> list[str]:
    """Tokens of a function body without comments; a string literal is one
    token."""
    tokens: list[str] = []
    stack = [body]
    while stack:
        node = stack.pop()
        if node.type == "comment":
            continue
        if node.type in _STRING_NODES or node.child_count == 0:
            text = _text(node)
            if text and text != "\n":
                tokens.append(text)
            continue
        stack.extend(reversed(node.children))
    return tokens


def _descendants(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _string_value(node) -> str:
    text = _text(node)
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "`"}:
        return text[1:-1]
    return text


def _text(node) -> str:
    return node.text.decode("utf-8", errors="replace") if node is not None else ""


def _parse(source: str):
    """Root node of a Go file, or None when the grammar is unavailable."""
    parser = _parser()
    if parser is None:
        return None
    return parser.parse(source.encode("utf-8", errors="surrogatepass")).root_node


@functools.cache
def _parser():
    try:
        from tree_sitter import Parser

        from skylos.visitors.languages.go.quality import GO_LANG
    except ImportError:  # pragma: no cover - tree-sitter is a core dependency
        return None
    return Parser(GO_LANG) if GO_LANG is not None else None


def _parameters(function) -> list:
    params = function.child_by_field_name("parameters")
    if params is None:
        return []
    return [
        child
        for child in params.named_children
        if child.type in {"parameter_declaration", "variadic_parameter_declaration"}
    ]


def _single_pointer_param(params: list, type_name: str) -> bool:
    """One parameter of type ``*T`` or ``*pkg.T`` (``cmd/go`` does not
    resolve how ``testing`` was imported either)."""
    if len(params) != 1 or params[0].type != "parameter_declaration":
        return False
    if len(params[0].children_by_field_name("name")) > 1:
        return False
    return _pointer_type_name(params[0].child_by_field_name("type")) == type_name


def _pointer_type_name(node) -> str | None:
    if node is None or node.type != "pointer_type" or not node.named_children:
        return None
    return _type_name(node.named_children[0])


def _type_name(node) -> str | None:
    if node is None:
        return None
    if node.type == "type_identifier":
        return _text(node)
    if node.type == "qualified_type":
        return _text(node.child_by_field_name("name"))
    return None


def _param_name(param) -> str | None:
    names = param.children_by_field_name("name")
    if len(names) != 1:
        return None
    name = _text(names[0])
    return None if name == "_" else name


def _method_on(call, receivers: set[str] | frozenset[str]) -> str | None:
    """``m`` for a call ``x.m(...)`` where ``x`` is one of ``receivers``."""
    if call.type != "call_expression":
        return None
    function = call.child_by_field_name("function")
    if function is None or function.type != "selector_expression":
        return None
    operand = function.child_by_field_name("operand")
    if operand is None or operand.type != "identifier":
        return None
    if _text(operand) not in receivers:
        return None
    return _text(function.child_by_field_name("field"))


def _arguments(call) -> list:
    arguments = call.child_by_field_name("arguments")
    if arguments is None:
        return []
    return [child for child in arguments.named_children if child.type != "comment"]


def _range_source(node):
    if node.type == "for_statement":
        for clause in node.named_children:
            if clause.type == "range_clause":
                return clause.child_by_field_name("right")
    return None


def _bindings(node):
    """Yield simple variable names and their corresponding assigned expressions."""
    if node.type in {"short_var_declaration", "assignment_statement"}:
        names = node.child_by_field_name("left").named_children
        value = node.child_by_field_name("right")
    elif node.type == "var_spec":
        names = node.children_by_field_name("name")
        value = node.child_by_field_name("value")
    else:
        return
    values = value.named_children if value is not None else []
    for index, name in enumerate(names):
        if name.type == "identifier":
            yield _text(name), values[index] if len(values) == len(names) else None


def _literals(nodes) -> dict[str, object]:
    """Variables bound once to a composite literal. Other bindings hide outer names."""
    found: dict[str, object] = {}
    for root in nodes:
        if root.type in {"function_declaration", "method_declaration"}:
            continue
        for node in _descendants(root):
            for name, value in _bindings(node):
                known = value is not None and value.type == "composite_literal"
                found[name] = value if known and name not in found else None
    return found
