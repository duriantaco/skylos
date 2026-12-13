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


_PURE_CONSTRUCTORS = frozenset(
    {"Array", "Date", "Error", "Map", "Object", "RegExp", "Set", "WeakMap", "WeakSet"}
)
_PURE_STATIC_CALLS = frozenset({("Date", "now"), ("Math", "random")})
_PURE_CALLS = frozenset({"Symbol"})
_LITERAL_ARGUMENT_NODES = frozenset(
    {
        "arguments",
        "array",
        "escape_sequence",
        "false",
        "null",
        "number",
        "object",
        "pair",
        "property_identifier",
        "string",
        "string_fragment",
        "template_string",
        "true",
        "undefined",
    }
)
_BINDING_PARENTS = frozenset(
    {
        "array_pattern",
        "assignment_pattern",
        "catch_clause",
        "for_in_statement",
        "formal_parameters",
        "import_clause",
        "import_specifier",
        "namespace_import",
        "object_pattern",
        "optional_parameter",
        "pair_pattern",
        "required_parameter",
        "rest_pattern",
    }
)
_NAMED_DECLARATIONS = frozenset(
    {
        "abstract_class_declaration",
        "class",
        "class_declaration",
        "enum_declaration",
        "function_declaration",
        "function_expression",
        "generator_function_declaration",
        "interface_declaration",
        "internal_module",
        "module",
        "type_alias_declaration",
        "variable_declarator",
    }
)


def _text(node) -> str:
    return (node.text or b"").decode("utf-8", "replace")


def _pure_constructor_name(node) -> str | None:
    ctor = node.child_by_field_name("constructor")
    if ctor is None or ctor.type != "identifier":
        return None
    return _text(ctor) if _text(ctor) in _PURE_CONSTRUCTORS else None


def _pure_call_name(fn) -> str | None:
    if fn.type == "identifier":
        return _text(fn) if _text(fn) in _PURE_CALLS else None
    if fn.type != "member_expression":
        return None
    obj = fn.child_by_field_name("object")
    prop = fn.child_by_field_name("property")
    if obj is None or prop is None or obj.type != "identifier":
        return None
    return _text(obj) if (_text(obj), _text(prop)) in _PURE_STATIC_CALLS else None


def _pure_builtin_name(node) -> str | None:
    """The JS built-in that a call or construction with no lasting effect names."""
    if node.type == "new_expression":
        return _pure_constructor_name(node)
    fn = node.child_by_field_name("function") if node.type == "call_expression" else None
    return _pure_call_name(fn) if fn is not None else None


def _literal_arguments(node) -> bool:
    stack = [node.child_by_field_name("arguments")]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        if current.type not in _LITERAL_ARGUMENT_NODES:
            return False
        stack.extend(current.named_children)
    return True


def _binds_name(node) -> bool:
    parent = node.parent
    if parent is None:
        return False
    if parent.type in _BINDING_PARENTS:
        return True
    return parent.type in _NAMED_DECLARATIONS and parent.child_by_field_name("name") == node


def _file_binds(node, name: str) -> bool:
    """True when the file declares ``name`` anywhere, so it may not be the built-in."""
    root = node
    while root.parent is not None:
        root = root.parent
    stack = [root]
    while stack:
        current = stack.pop()
        if current.type in {"identifier", "type_identifier"} and _text(current) == name:
            if _binds_name(current):
                return True
        stack.extend(current.named_children)
    return False


def _is_pure_builtin_value(node) -> bool:
    """A built-in collection, date or symbol made from literals, which starts nothing."""
    name = _pure_builtin_name(node)
    return name is not None and _literal_arguments(node) and not _file_binds(node, name)


def has_eager_effect(value) -> bool:
    """True when evaluating ``value`` calls, constructs or awaits something.

    Bodies of nested functions and classes run later, so they do not count, and
    neither do built-ins such as ``new Map()`` or ``Date.now()`` built from literals.
    """
    stack = [value] if value is not None else []
    while stack:
        node = stack.pop()
        if node.type in _EFFECT_NODES and not _is_pure_builtin_value(node):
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
