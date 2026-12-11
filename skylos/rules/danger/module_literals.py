"""Module names whose every read is one top-level literal."""

from __future__ import annotations

import ast
from collections import Counter

from .import_proof import _bound_names
from .module_namespace import module_name_for, module_rebinding


def single_binding_literals(tree: ast.Module, file_path=None) -> dict[str, ast.Constant]:
    """Names bound exactly once in the whole file, by a top-level assignment
    of a constant. No other scope binds the name, so every read of it in the
    file is that constant. Dynamic namespace writes disable the table."""
    dynamic, rebound = module_rebinding(tree, module_name_for(file_path))
    if dynamic:
        return {}
    counts = Counter(name for name, _kind, _value in _bound_names(tree))
    literals = dict(filter(None, map(_top_level_literal, tree.body)))
    return {
        name: value
        for name, value in literals.items()
        if counts[name] == 1 and name not in rebound
    }


def _top_level_literal(statement):
    if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
        target, value = statement.targets[0], statement.value
    elif isinstance(statement, ast.AnnAssign):
        target, value = statement.target, statement.value
    else:
        return None
    if isinstance(target, ast.Name) and isinstance(value, ast.Constant):
        return target.id, value
    return None


def literal_value(node, literals):
    """The constant ``node`` always evaluates to, or None."""
    if isinstance(node, ast.Constant):
        return node
    if isinstance(node, ast.Name):
        return literals.get(node.id)
    return None
