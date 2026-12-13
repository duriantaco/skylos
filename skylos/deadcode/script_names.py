"""Names that a piece of JavaScript uses but does not declare."""

from __future__ import annotations

_GLOBAL_OBJECTS = frozenset({b"globalThis", b"self", b"top", b"parent", b"window"})
_DECLARATIONS = frozenset(
    {
        "class_declaration",
        "function_declaration",
        "generator_function_declaration",
        "variable_declarator",
    }
)
_PARAMETERS = frozenset({"formal_parameters", "required_parameter", "optional_parameter"})
_NAMES = frozenset({"identifier", "shorthand_property_identifier"})


def used_names(code: str) -> set[str]:
    """Functions and variables that ``code`` expects other scripts to define.

    The code of a template may be broken by what the server fills in. The
    parser then keeps the parts that it can read."""
    from skylos.visitors.languages.typescript.file_references import _parse_js

    source = code.encode("utf-8")
    tree = _parse_js("page.js", source)
    used: set[bytes] = set()
    declared: set[bytes] = set()
    stack = [tree.root_node] if tree is not None else []
    while stack:
        node = stack.pop()
        stack.extend(node.named_children)
        name = _global_name(node)
        if name is None:
            continue
        (declared if _is_declared(node) else used).add(name)
    return {name.decode("utf-8", "replace") for name in used - declared}


def _global_name(node) -> bytes | None:
    if node.type in _NAMES:
        return node.text
    if node.type != "member_expression":
        return None
    owner = node.child_by_field_name("object")
    member = node.child_by_field_name("property")
    is_global = owner is not None and owner.text in _GLOBAL_OBJECTS
    return member.text if is_global and member is not None else None


def _is_declared(node) -> bool:
    parent = node.parent
    if parent is None or node.type == "member_expression":
        return False
    if parent.type in _PARAMETERS:
        return True
    return parent.type in _DECLARATIONS and parent.child_by_field_name("name") == node
