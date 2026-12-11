"""Values whose evaluation can start an effect that the stored result keeps alive."""

from __future__ import annotations

from ._pattern_imports import node_text
from .build_configs import _js_unescape

_EFFECT_NODES = frozenset({"call_expression", "new_expression", "await_expression"})
_DEFERRED_NODES = frozenset(
    {
        "arrow_function",
        "class",
        "class_declaration",
        "function",
        "function_expression",
        "generator_function",
        "method_definition",
    }
)


def has_eager_effect(value) -> bool:
    """True when evaluating ``value`` calls, constructs or awaits something.

    Bodies of nested functions and classes run later, so they do not count.
    """
    stack = [value] if value is not None else []
    while stack:
        node = stack.pop()
        if node.type in _EFFECT_NODES:
            return True
        if node.type not in _DEFERRED_NODES:
            stack.extend(node.named_children)
    return False


def assigned_value(target):
    """The right-hand side assigned to a write target, if it is an assignment."""
    while (parent := target.parent) is not None:
        if parent.type == "assignment_expression":
            return parent.child_by_field_name("right")
        if parent.type == "for_in_statement":
            return None
        target = parent
    return None


def eager_this_write_names(target, receiver, source: bytes) -> tuple[str, ...]:
    """The field name of a ``this.<name> = <value>`` write whose value starts an effect.

    Keeping such a field keeps the effect alive, so the write counts as a use.
    """
    prop = target.child_by_field_name("property")
    if receiver is None or receiver.type != "this" or prop is None:
        return ()
    if not has_eager_effect(assigned_value(target)):
        return ()
    return (_js_unescape(node_text(prop, source)),)
