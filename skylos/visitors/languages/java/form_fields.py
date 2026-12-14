"""Recognize getters of a form whose fields were checked against a pattern.

Spring checks a ``@Valid`` form before it calls the handler. A handler that
takes a ``BindingResult`` is called in any case and has to look at it.
"""

from __future__ import annotations

from .members import annotation_name, annotations, reader
from .regex_text import matched_text

_VALIDATED = frozenset({"Valid", "Validated"})
_ERRORS = frozenset({"BindingResult", "Errors"})
_EXITS = frozenset({"return_statement", "throw_statement"})


def is_checked_field(analyzer, call, kinds: frozenset[str]) -> bool:
    """``form.getName()`` of a ``@Valid`` form with ``@Pattern`` on ``name``, if
    the pattern only matches one of these kinds of text (see ``regex_text``)."""
    form = analyzer._strip_parentheses(call.child_by_field_name("object"))
    if form is None or form.type != "identifier" or analyzer._call_args(call):
        return False
    handler = analyzer._enclosing_method(call)
    parameter = _validated_parameter(analyzer, handler, analyzer._text(form))
    if parameter is None or analyzer.source_helpers is None:
        return False
    name = analyzer._call_name(call).removeprefix("get")
    raw_type = analyzer._param_type(parameter)
    declaration, source = analyzer.source_helpers.type_declaration(raw_type)
    return (
        declaration is not None
        and _pattern_of_field(declaration, reader(source), call=name) in kinds
        and not _is_changed(analyzer, form, f"set{name}")
        and _errors_are_handled(analyzer, handler, call)
    )


def _validated_parameter(analyzer, handler, name: str):
    for parameter in analyzer._formal_parameters(handler) if handler else []:
        if analyzer._param_name(parameter) == name:
            is_checked = analyzer._annotation_names(parameter) & _VALIDATED
            return parameter if is_checked else None
    return None


def _is_changed(analyzer, form, setter: str) -> bool:
    bindings = analyzer.values.bindings
    binding = bindings.binding(form)
    return (
        binding is None
        or bindings.is_assigned(binding)
        or any(
            mention.parent.type == "method_invocation"
            and analyzer._call_name(mention.parent) == setter
            for mention in bindings.mentions(binding)
        )
    )


def _errors_are_handled(analyzer, handler, call) -> bool:
    """Whether ``call`` only runs if the form has no errors."""
    checks = {
        f"{analyzer._param_name(parameter)}.hasErrors()"
        for parameter in analyzer._formal_parameters(handler)
        if analyzer._simple_name(analyzer._param_type(parameter)) in _ERRORS
    }
    node = call
    while checks and node.id != handler.id:
        if _is_behind_check(analyzer, node, checks):
            return True
        node = node.parent
    return not checks


def _is_behind_check(analyzer, node, checks: set[str]) -> bool:
    parent = node.parent
    if parent.type == "if_statement":
        is_consequence = parent.child_by_field_name("consequence").id == node.id
        passed = {f"!{check}" for check in checks}
        return is_consequence and _has_operand(analyzer, parent, "&&", passed)
    return parent.type == "block" and any(
        _leaves_on_errors(analyzer, statement, checks)
        for statement in parent.named_children
        if statement.end_byte <= node.start_byte
    )


def _leaves_on_errors(analyzer, statement, checks: set[str]) -> bool:
    if statement.type != "if_statement":
        return False
    last = statement.child_by_field_name("consequence")
    if last.type == "block" and last.named_children:
        last = last.named_children[-1]
    return last.type in _EXITS and _has_operand(analyzer, statement, "||", checks)


def _has_operand(analyzer, statement, operator: str, wanted: set[str]) -> bool:
    condition = statement.child_by_field_name("condition")
    operands = analyzer.values.narrowing.operands(condition, operator)
    return any(analyzer._text(operand) in wanted for operand in operands)


def _pattern_of_field(declaration, text, *, call: str) -> str | None:
    field = call[:1].lower() + call[1:]
    body = declaration.child_by_field_name("body")
    kind = None
    for member in body.named_children if body is not None else []:
        if member.type == "field_declaration":
            declarator = member.child_by_field_name("declarator")
            if text(declarator.child_by_field_name("name")) == field:
                kinds = [_matched_kind(node, text) for node in annotations(member)]
                kind = next(filter(None, kinds), None)
        elif member.type == "method_declaration":
            name = text(member.child_by_field_name("name"))
            if name in {call, f"get{call}"} and not _returns(member, text, field):
                return None
    return kind


def _returns(method, text, field: str) -> bool:
    body = "".join(text(method.child_by_field_name("body")).split())
    return body in {f"{{return{field};}}", f"{{returnthis.{field};}}"}


def _matched_kind(annotation, text) -> str | None:
    """``@Pattern(regexp = "[a-z]+")``, checked in every group"""
    if annotation_name(annotation, text) != "Pattern":
        return None
    values = {}
    for pair in annotation.child_by_field_name("arguments").named_children:
        if pair.type == "element_value_pair":
            key = text(pair.child_by_field_name("key"))
            values[key] = pair.child_by_field_name("value")
    expression = values.get("regexp")
    if expression is None or "groups" in values or "flags" in values:
        return None
    is_text = expression.type == "string_literal"
    return matched_text(text(expression)[1:-1]) if is_text else None
