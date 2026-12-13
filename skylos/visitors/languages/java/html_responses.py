"""Report request data that a web handler returns as HTML."""

from __future__ import annotations

import re

from . import models

_MAPPINGS = models.SPRING_HANDLER_ANNOTATIONS
_JAXRS = models.JAXRS_HANDLER_ANNOTATIONS
_TEXT_RESULTS = frozenset({"CharSequence", "Object", "String"})
_WRAPPERS = frozenset({"HttpEntity", "ResponseEntity"})
_HTML_TYPE = re.compile(r"TEXT_HTML|text/html|XHTML|application/xhtml", re.IGNORECASE)
# A browser asks for HTML first, and Spring then sends a ``String`` as HTML. The
# handler means HTML if the text it returns has HTML elements.
_ELEMENT = re.compile(
    r"<(?:!doctype html|a|b|body|br|button|center|code|div|em|font|form|h[1-6]|head"
    r"|html|i|iframe|img|input|label|li|ol|option|p|pre|script|select|span|strong"
    r"|style|table|td|textarea|th|title|tr|ul)\b",
    re.IGNORECASE,
)


def check_html_result(analyzer, statement, state):
    """Check a ``return`` statement of a handler."""
    handler = _handler_of(analyzer, statement)
    value = analyzer._first_expression_child(statement)
    if handler is None or value is None or state.doubtful:
        return
    body, is_html = _response_body(analyzer, value)
    if body is None:
        return
    if is_html is None:
        is_html = _declared_as_html(analyzer, handler)
    if is_html is None:
        is_html = _returns_markup(analyzer, handler, body)
    facts = analyzer._expr_facts(body, state)
    if is_html and facts.tainted and not facts.xss_safe:
        analyzer._add_finding(
            "SKY-D226",
            "HIGH",
            "Request data is returned as HTML without encoding. Encode it or return it as JSON.",
            analyzer._line(statement),
            cwe="CWE-79",
        )


def _handler_of(analyzer, statement):
    """The handler method that ``statement`` returns text from."""
    current = statement.parent
    while current is not None and current.type != "method_declaration":
        if current.type in {"lambda_expression", "constructor_declaration"}:
            return None
        current = current.parent
    if current is None or not _returns_text(analyzer, current):
        return None
    annotations = analyzer._annotation_names(current)
    if annotations & _JAXRS:
        return current if _declared_as_html(analyzer, current) else None
    owner = analyzer._enclosing_class(current)
    if not annotations & _MAPPINGS or owner is None:
        return None
    on_class = analyzer._annotation_names(owner)
    if {"ResponseBody", "RestController"} & (annotations | on_class):
        return current
    # ``ResponseEntity`` is written to the response in every controller.
    is_entity = _wrapper(analyzer, current) is not None
    return current if is_entity and "Controller" in on_class else None


def _wrapper(analyzer, method) -> str | None:
    result = method.child_by_field_name("type")
    if result.type != "generic_type":
        return None
    name = analyzer._simple_name(analyzer._text(result.named_children[0]))
    return name if name in _WRAPPERS else None


def _returns_text(analyzer, method) -> bool:
    result = method.child_by_field_name("type")
    if _wrapper(analyzer, method) is None:
        return analyzer._simple_name(analyzer._text(result)) in _TEXT_RESULTS
    argument = result.named_children[1].named_children
    if len(argument) != 1 or argument[0].type == "wildcard":
        return True
    return analyzer._simple_name(analyzer._text(argument[0])) in _TEXT_RESULTS


def _declared_as_html(analyzer, method) -> bool | None:
    """What ``produces`` or ``@Produces`` says about the response."""
    for node in (method, analyzer._enclosing_class(method)):
        for annotation in _annotations(node):
            declared = _media_type(analyzer, annotation)
            if declared:
                return _HTML_TYPE.search(declared) is not None
    return None


def _annotations(node) -> list:
    if node is None:
        return []
    return [
        annotation
        for modifiers in node.children
        if modifiers.type == "modifiers"
        for annotation in modifiers.children
        if annotation.type == "annotation"
    ]


def _media_type(analyzer, annotation) -> str:
    name = analyzer._simple_name(analyzer._text(annotation.child_by_field_name("name")))
    arguments = annotation.child_by_field_name("arguments")
    if name == "Produces":
        return analyzer._text(arguments)
    if name not in _MAPPINGS:
        return ""
    return "".join(
        analyzer._text(pair.child_by_field_name("value"))
        for pair in arguments.named_children
        if pair.type == "element_value_pair"
        and analyzer._text(pair.child_by_field_name("key")) == "produces"
    )


def _response_body(analyzer, value) -> tuple:
    """The text in ``value``, and whether ``value`` itself says that it is HTML."""
    value = analyzer._strip_parentheses(value)
    if value.type == "object_creation_expression":
        if analyzer._object_creation_type(value) not in _WRAPPERS:
            return value, None
        args = analyzer._object_creation_args(value)
        # Headers can carry any content type.
        return (args[0], None) if 0 < len(args) < 3 else (None, None)
    links = {}
    call = value
    while call is not None and call.type == "method_invocation":
        links.setdefault(analyzer._call_name(call), analyzer._call_args(call))
        call = call.child_by_field_name("object")
    if not links or call is None or analyzer._text(call) != "ResponseEntity":
        return value, None
    if "headers" in links or "header" in links:
        return None, None
    args = links.get("body") or links.get("ok")
    is_html = None
    if links.get("contentType"):
        declared = analyzer._text(links["contentType"][0])
        is_html = _HTML_TYPE.search(declared) is not None
    return (args[0] if args else None), is_html


def _returns_markup(analyzer, method, body) -> bool:
    """Whether the returned text is put together from pieces of HTML."""
    pieces = [body]
    names = {
        analyzer._text(node)
        for node in analyzer._iter_nodes(body)
        if node.type == "identifier"
    }
    for node in analyzer._iter_nodes(method):
        if _changed_name(analyzer, node) in names:
            pieces.append(node)
    return any(
        _ELEMENT.search(analyzer._text(literal))
        for piece in pieces
        for literal in analyzer._iter_nodes(piece)
        if literal.type == "string_literal"
    )


def _changed_name(analyzer, node) -> str:
    """The variable that ``node`` gives a value or appends to."""
    field = {
        "assignment_expression": "left",
        "method_invocation": "object",
        "variable_declarator": "name",
    }.get(node.type)
    target = node.child_by_field_name(field) if field else None
    return analyzer._text(target) if target is not None else ""
