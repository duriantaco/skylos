"""Names that a piece of JavaScript uses but does not declare."""

from __future__ import annotations

from collections import defaultdict

_GLOBAL_OBJECTS = frozenset({b"globalThis", b"self", b"top", b"parent", b"window"})
_DECLARATIONS = frozenset(
    {
        "class_declaration",
        "function_declaration",
        "generator_function_declaration",
        "variable_declarator",
    }
)
_FUNCTIONS = frozenset(
    {
        "arrow_function",
        "function_declaration",
        "function_expression",
        "generator_function",
        "generator_function_declaration",
        "method_definition",
        "program",
    }
)
_SCOPES = _FUNCTIONS | {
    "statement_block",
    "catch_clause",
    "for_statement",
    "for_in_statement",
}
_NAMES = frozenset({"identifier", "shorthand_property_identifier"})


def used_names(code: str) -> set[str]:
    """Functions and variables that ``code`` expects other scripts to define.

    The code of a template may be broken by what the server fills in. The
    parser then keeps the parts that it can read."""
    from skylos.visitors.languages.typescript.file_references import _parse_js

    source = code.encode("utf-8")
    tree = _parse_js("page.js", source)
    if tree is None:
        return set()
    root = tree.root_node
    used = []
    declared: dict[bytes, set[int]] = defaultdict(set)
    stack = [root]
    while stack:
        node = stack.pop()
        stack.extend(node.named_children)
        name = _global_name(node)
        if name is None:
            continue
        scope = _declaration_scope(node)
        if scope is not None:
            declared[name].add(scope.id)
        else:
            used.append((node, name))
    return {
        name.decode("utf-8", "replace")
        for node, name in used
        if not _is_local(node, name, declared, root.id)
    }


def _global_name(node) -> bytes | None:
    if node.type in _NAMES:
        return node.text
    if node.type != "member_expression":
        return None
    owner = node.child_by_field_name("object")
    member = node.child_by_field_name("property")
    is_global = owner is not None and owner.text in _GLOBAL_OBJECTS
    return member.text if is_global and member is not None else None


def _declaration_scope(node):
    parent = node.parent
    if parent is None or node.type == "member_expression":
        return None
    if parent.type in _DECLARATIONS and parent.child_by_field_name("name") == node:
        current = parent.parent
        scopes = _FUNCTIONS if current.type == "variable_declaration" else _SCOPES
        while current is not None and current.type not in scopes:
            current = current.parent
        return current
    return _parameter_or_expression_scope(node, parent)


def _parameter_or_expression_scope(node, parent):
    if parent.type in {"arrow_function", "catch_clause"}:
        return parent if parent.child_by_field_name("parameter") == node else None
    if parent.type in {"function_expression", "generator_function"}:
        return parent if parent.child_by_field_name("name") == node else None
    if parent.type in {"required_parameter", "optional_parameter"}:
        if parent.child_by_field_name("pattern") != node:
            return None
        parent = parent.parent
    return parent.parent if parent.type == "formal_parameters" else None


def _is_local(node, name, declared, root_id) -> bool:
    """A parameter named greet shadows greet(), but leaves window.greet() visible."""
    if node.type == "member_expression":
        if root_id in declared.get(name, ()):
            return True
        name = node.child_by_field_name("object").text
    scopes = declared.get(name)
    if not scopes:
        return False
    current = node.parent
    while current is not None:
        if current.id in scopes:
            return True
        current = current.parent
    return False
