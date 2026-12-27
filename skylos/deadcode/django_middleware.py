"""Follow literal Django middleware entries through import-time list edits."""

from __future__ import annotations

import ast
from collections import Counter

from skylos.deadcode.framework_liveness import _literal_truth
from skylos.deadcode.web_framework_ast import _assigned, _literal

# A sequence keeps duplicates because remove() deletes only the first match.
_MAX_VARIANTS = 64
_MAX_ENTRIES = 1024


def _named(node, name):
    return isinstance(node, ast.Name) and node.id == name


def _filter_entries(entries, target, test):
    if _literal_truth(test) is False:
        return ()
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return entries
    op, left, right = test.ops[0], test.left, test.comparators[0]
    if isinstance(op, (ast.Eq, ast.NotEq)) and _named(right, target):
        left, right = right, left
    if not _named(left, target):
        return entries
    choices = _choices(op, right)
    if choices is None:
        return entries
    include = isinstance(op, (ast.Eq, ast.In))
    return tuple(entry for entry in entries if (entry in choices) == include)


def _choices(op, value):
    if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(_literal(value), str):
        return {_literal(value)}
    if (
        isinstance(op, (ast.In, ast.NotIn))
        and isinstance(value, (ast.Tuple, ast.List, ast.Set))
        and all(isinstance(_literal(item), str) for item in value.elts)
    ):
        return {_literal(item) for item in value.elts}
    return None


def _filtered(node, name, current):
    loop = node.generators[0]
    if not isinstance(loop.target, ast.Name) or not _named(node.elt, loop.target.id):
        return ()
    entries = _sequence(loop.iter, name, current)
    for test in loop.ifs:
        entries = _filter_entries(entries, loop.target.id, test)
    return entries


def _sequence(node, name, current):
    if _named(node, name):
        return current
    if isinstance(node, (ast.List, ast.Tuple)):
        items = []
        for item in node.elts:
            if isinstance(item, ast.Starred):
                items.extend(_sequence(item.value, name, current))
            else:
                items.append(_literal(item))
            if len(items) > _MAX_ENTRIES:
                return ()
        return tuple(items)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _sequence(node.left, name, current) + _sequence(
            node.right, name, current
        )
    if isinstance(node, ast.ListComp) and len(node.generators) == 1:
        return _filtered(node, name, current)
    return ()


def _index(node):
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        value = _literal(node.operand)
        return -value if isinstance(value, int) else None
    value = _literal(node)
    return value if isinstance(value, int) else None


def _replace_index(entries, node, replacement):
    index = _index(node)
    if index is None or not -len(entries) <= index < len(entries):
        return entries
    index %= len(entries)
    return entries[:index] + replacement + entries[index + 1 :]


def _insert(entries, position, item):
    index = _index(position)
    if index is None:
        return (*entries, _literal(item))
    return (*entries[:index], _literal(item), *entries[index:])


def _edit(entries, name, call):
    match call.func.attr, call.args:
        case "append", [item]:
            return (*entries, _literal(item))
        case "extend", [items]:
            return entries + _sequence(items, name, entries)
        case "insert", [position, item]:
            return _insert(entries, position, item)
        case "remove", [ast.Constant(value=str(value))]:
            if value in entries:
                index = entries.index(value)
                return entries[:index] + entries[index + 1 :]
        case "clear", []:
            return ()
        case "pop", []:
            return entries[:-1]
        case "pop", [position]:
            return _replace_index(entries, position, ())
    return entries


def _assignment(statement, name, states):
    targets, value = _assigned(statement)
    if value is not None and any(_named(target, name) for target in targets):
        options = _branches(value) if isinstance(value, ast.IfExp) else (value,)
        return _alternatives({_sequence(v, name, s) for v in options for s in states})
    if isinstance(statement, ast.AnnAssign) and value is None:
        return states
    if isinstance(statement, ast.Delete):
        targets = statement.targets
    return _subscripts(targets, value, name, states)


def _subscripts(targets, value, name, states):
    for target in targets:
        if not isinstance(target, ast.Subscript) or not _named(target.value, name):
            continue
        if isinstance(target.slice, ast.Slice):
            if not any((target.slice.lower, target.slice.upper, target.slice.step)):
                states = {_sequence(value, name, s) for s in states}
        else:
            replacement = () if value is None else (_literal(value),)
            states = {_replace_index(s, target.slice, replacement) for s in states}
    return states


def _step(statement, name, states):
    if isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Delete)):
        return _assignment(statement, name, states)
    if (
        isinstance(statement, ast.AugAssign)
        and _named(statement.target, name)
        and isinstance(statement.op, ast.Add)
    ):
        return {s + _sequence(statement.value, name, s) for s in states}
    if isinstance(statement, ast.Expr) and _list_call(statement.value, name):
        return {_edit(s, name, statement.value) for s in states}
    return states


def _list_call(node, name):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and _named(node.func.value, name)
    )


def _branches(node):
    truth = _literal_truth(node.test)
    if truth is not False:
        yield node.body
    if truth is not True:
        yield node.orelse


def _alternatives(states):
    if len(states) <= _MAX_VARIANTS:
        return states
    # Many independent flags can double the possible lists at each branch.
    # Keep the highest possible count of each path for subsequent remove().
    counts = Counter()
    for entries in states:
        counts |= Counter(entries)
    return {tuple(counts.elements())}


def _suite(body, name, states, helpers):
    for statement in body:
        if isinstance(statement, (ast.Return, ast.Raise)):
            break
        if isinstance(statement, ast.If):
            paths = (_suite(b, name, states, helpers) for b in _branches(statement))
            states = _alternatives(set().union(*paths))
            continue
        call = getattr(statement, "value", None)
        if isinstance(call, ast.Call):
            helper = helpers.get((call.lineno, call.col_offset))
            if helper:
                states = _suite(helper, name, states, {})
        states = _step(statement, name, states)
        if any(len(entries) > _MAX_ENTRIES for entries in states):
            return set()
    return states


def middleware_paths(scanner):
    """Read the source selected for MIDDLEWARE, including named settings imports."""
    name = scanner.setting_source_names.get("MIDDLEWARE")
    if not name:
        return set()
    states = _suite(scanner.tree.body, name, {()}, scanner.setting_helpers(name))
    return {path for entries in states for path in entries if isinstance(path, str)}
