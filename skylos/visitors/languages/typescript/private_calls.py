"""Every call of a method that only its own class may call."""

from __future__ import annotations

from .express_taint import _iter_nodes, _text

_MEMBER_NAMES = frozenset(
    {
        "property_identifier",
        "private_property_identifier",
        "shorthand_property_identifier_pattern",
    }
)
_DECLARATIONS = frozenset({"method_definition", "method_signature"})


def private_method_calls(source: bytes, root, method) -> list:
    """The calls of a private method; empty when one of them may be hidden: a
    decorator hands the method out, it is used without being called, or the
    file picks a method by a name it computes."""
    if not _is_private(source, method) or _is_decorated(method):
        return []
    name = _text(source, method.child_by_field_name("name"))
    calls = []
    for node in _iter_nodes(root):
        if node.type == "subscript_expression" and _may_pick(source, node, name):
            return []
        if node.type not in _MEMBER_NAMES or _text(source, node) != name:
            continue
        if node.parent.type in _DECLARATIONS:
            continue
        call = _call_of(node)
        if call is None:
            return []
        calls.append(call)
    return calls


def _is_private(source: bytes, method) -> bool:
    name = method.child_by_field_name("name")
    return name.type == "private_property_identifier" or any(
        child.type == "accessibility_modifier" and _text(source, child) == "private"
        for child in method.children
    )


def _is_decorated(method) -> bool:
    before = method.prev_named_sibling
    return (before is not None and before.type == "decorator") or any(
        child.type == "decorator" for child in method.children
    )


def _may_pick(source: bytes, node, name: str) -> bool:
    """``this[action]`` and ``this['find']``, but not ``rows[0]``."""
    index = node.child_by_field_name("index")
    if index.type == "number":
        return False
    if index.type == "string":
        return _text(source, index)[1:-1] == name
    call = node.parent
    owner = node.child_by_field_name("object")
    return owner.type == "this" or (
        call.type == "call_expression" and call.child_by_field_name("function") == node
    )


def _call_of(name):
    member = name.parent
    if member.type != "member_expression":
        return None
    call = member.parent
    if call.type != "call_expression" or call.child_by_field_name("function") != member:
        return None
    return call
