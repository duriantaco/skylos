"""Whether code compares a looked-up class with a base class before using it."""

from __future__ import annotations

from .syntax import CONSTANTS, DEFINITIONS, RubyFile, call_syntax

_ORDER = frozenset({"<", "<=", ">", ">="})
_VARIABLES = frozenset({"identifier", "instance_variable"})
_ASSIGNMENTS = frozenset({"assignment", "operator_assignment"})
_MODIFIERS = frozenset({"if_modifier", "unless_modifier"})
_LISTED = frozenset({"include?", "key?", "member?"})
_ANCESTRY = frozenset({"ancestors", "in?", "superclass"})
# Questions that any class can answer; they do not limit which class it is.
_NEUTRAL = frozenset({"is_a?", "nil?", "present?", "respond_to?"})
# Expressions that hand the value of one of their parts to the outside.
_RESULTS = frozenset(
    """begin binary body_statement conditional else if elsif ensure
    parenthesized_statements rescue rescue_modifier then unless""".split()
)
_CONDITIONS = frozenset(
    """binary conditional elsif if if_modifier parenthesized_statements unary unless
    unless_modifier""".split()
)


def class_is_tested(file: RubyFile, lookup) -> bool:
    """``lookup`` is the call that turns a name into a class."""
    if _ordered(lookup):
        return True
    assignment = _assignment_of(lookup)
    if assignment is None:
        return False
    name = file.text(assignment.child_by_field_name("left"))
    for use in _in_order(_definition_of(assignment)):
        if use.start_byte < assignment.end_byte or use.type not in _VARIABLES:
            continue
        if file.text(use) == name and not _says_nothing(file, use):
            return _limits_class(file, use)
    return False


def _assignment_of(node):
    while node.parent is not None and node.parent.type in _RESULTS:
        node = node.parent
    parent = node.parent
    if parent is None or parent.type not in _ASSIGNMENTS:
        return None
    target = parent.child_by_field_name("left")
    return parent if target.type in _VARIABLES else None


def _definition_of(node):
    while node.parent is not None and node.type not in DEFINITIONS:
        node = node.parent
    return node


def _in_order(node):
    """All nodes in the order they run: ``x if test`` starts with the test."""
    pending = [node]
    while pending:
        current = pending.pop()
        yield current
        children = current.named_children
        pending.extend(children if current.type in _MODIFIERS else reversed(children))


def _ordered(node) -> bool:
    """``node < Base``"""
    parent = node.parent
    if parent is None or parent.type != "binary":
        return False
    operator = parent.child_by_field_name("operator")
    sides = [parent.child_by_field_name(side) for side in ("left", "right")]
    other = sides[0] if sides[1] == node else sides[1]
    return operator.type in _ORDER and other.type in CONSTANTS


def _call_around(node):
    """The call that ``node`` receives or is an argument of."""
    parent = node.parent
    if parent is not None and parent.type == "argument_list":
        parent = parent.parent
    return parent if parent is not None and parent.type == "call" else None


def _limits_class(file: RubyFile, use) -> bool:
    call = _call_around(use)
    if call is None:
        return _ordered(use)
    syntax = call_syntax(file, call)
    if syntax.receiver == use:
        return syntax.name in _ANCESTRY
    allowed = syntax.receiver
    listed = allowed is not None and allowed.type in CONSTANTS
    return listed and syntax.name in _LISTED


def _says_nothing(file: RubyFile, use) -> bool:
    call = _call_around(use)
    if call is not None:
        is_name = call.child_by_field_name("method") == use
        return is_name or call_syntax(file, call).name in _NEUTRAL
    return use.parent.type in _CONDITIONS and not _ordered(use)
