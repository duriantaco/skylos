"""Dart expressions as a primary expression and what is applied to it."""

from __future__ import annotations

from .fixed_values import first_child, text

_SUFFIXES = frozenset(
    {
        "argument_part",
        "cascade_section",
        "conditional_assignable_selector",
        "selector",
        "unconditional_assignable_selector",
    }
)
_ARGUMENTS = frozenset({"argument", "arguments", "named_argument"})
_IGNORED = frozenset(
    {
        "comment",
        "inferred_type",
        "label",
        "nullable_type",
        "type_arguments",
        "type_identifier",
        "void_type",
    }
)


def operands(nodes):
    """The expressions among sibling nodes, each with its selectors."""
    found = []
    for node in nodes:
        if not node.is_named and node.type not in {"this", "super"}:
            continue
        if node.type in _IGNORED or node.type.endswith(("_builtin", "_operator")):
            continue
        if node.type in _SUFFIXES and found:
            found[-1].append(node)
        else:
            found.append([node])
    return found


def flatten(nodes):
    """``a.b(c)[d]`` as ``a`` and ``[("call", "b", args), ("index", d)]``."""
    base, *suffixes = nodes
    operations = []
    if base.type == "method_invocation":
        base, operations = _invocation(base)
    for suffix in suffixes:
        _add_operation(suffix, operations)
    return base, operations


def receiver_of(closure):
    """The nodes of ``items`` in ``items.map(closure)``, or an empty list."""
    call = closure.parent
    while call.type in _ARGUMENTS:
        call = call.parent
    if call.type != "argument_part":
        return []
    if call.parent.type == "method_invocation":
        callee = call.parent.child_by_field_name("function")
        nodes = callee.children[:-1] if callee.type in _SUFFIXES else []
        return [node for node in nodes if node.type not in {".", "?."}]
    group = next(g for g in operands(call.parent.parent.children) if call.parent in g)
    return group[: group.index(call.parent) - 1]


def _invocation(node):
    callee = node.child_by_field_name("function")
    arguments = node.child_by_field_name("arguments")
    operations = []
    base = callee
    if callee.type in _SUFFIXES:
        receiver = [child for child in callee.children[:-1] if child.type not in {".", "?."}]
        base, operations = flatten(receiver)
        operations.append(("member", text(callee.children[-1]), callee))
    _add_call(arguments, operations)
    return base, operations


def _add_call(node, operations):
    name = None
    if operations and operations[-1][0] == "member":
        name = operations.pop()[1]
    operations.append(("call", name, node))


def _add_operation(node, operations):
    if node.type == "selector":
        node = node.children[0]
    if node.type == "argument_part":
        _add_call(node, operations)
    elif node.type == "!":
        return
    elif first_child(node, "index_selector") is not None:
        operations.append(("index", None, first_child(node, "index_selector")))
    elif node.type in _SUFFIXES and node.type != "cascade_section":
        operations.append(("member", text(node.children[-1]), node))
    else:
        operations.append(("other", None, node))
