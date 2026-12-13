"""Field paths such as ``query.sort`` and what a check proved about them."""

from __future__ import annotations

_COMMENTS = frozenset({"line_comment", "block_comment"})
_NAMES = frozenset({"identifier", "shorthand_field_identifier"})
_FIELD_NAMES = frozenset({"field_identifier", "identifier", "integer_literal"})
_CALLS = frozenset({"token_tree", "::"})
_ASSIGNMENTS = frozenset({"assignment_expression", "compound_assignment_expr"})
# Nodes whose ``mut`` applies to the variables of one of their parts.
_MUTABLE = {
    "let_declaration": "pattern",
    "mut_pattern": None,
    "parameter": "pattern",
    "reference_expression": "value",
}


def _children(node):
    return [child for child in node.named_children if child.type not in _COMMENTS]


def place_parts(node):
    """The names of ``a.b.c``, or None for any other expression."""
    parts = []
    while node is not None and node.type == "field_expression":
        field = node.child_by_field_name("field")
        if field is None or field.type not in _FIELD_NAMES:
            return None
        parts.append(field)
        node = node.child_by_field_name("value")
    if node is None or node.type != "identifier":
        return None
    return [node, *reversed(parts)]


def place_name(node):
    """``query.sort`` for that expression, whatever its layout."""
    parts = place_parts(node)
    if parts is None:
        return None
    return ".".join(part.text.decode("utf-8", "replace") for part in parts)


def token_path(tokens, start):
    """The names of ``a.b`` among macro tokens and the index after them. A name
    before parentheses is a call, not a field."""
    end = start + 1
    while (
        end + 1 < len(tokens)
        and tokens[end].type == "."
        and tokens[end + 1].type in _FIELD_NAMES
        and not (end + 2 < len(tokens) and tokens[end + 2].type in _CALLS)
    ):
        end += 2
    return tokens[start:end:2], end


def _is_mutable(node):
    kinds = [child.type for child in node.children]
    declared = node.child_by_field_name("type")
    if node.type == "parameter" and declared is not None:
        kinds += [child.type for child in declared.children]
    return "mutable_specifier" in kinds


def _changed_part(node):
    """The part of ``node`` with variables it assigns to or makes mutable."""
    if node.type in _ASSIGNMENTS:
        return node.child_by_field_name("left")
    if node.type not in _MUTABLE or not _is_mutable(node):
        return None
    part = _MUTABLE[node.type]
    return node if part is None else node.child_by_field_name(part)


def _descendants(node):
    pending = [node]
    while pending:
        part = pending.pop()
        yield part
        pending.extend(part.named_children)


def changed_names(function):
    """Variables whose fields can change while ``function`` runs."""
    changed = filter(None, map(_changed_part, _descendants(function)))
    return {
        name.text.decode("utf-8", "replace")
        for part in changed
        for name in _descendants(part)
        if name.type in _NAMES
    }
