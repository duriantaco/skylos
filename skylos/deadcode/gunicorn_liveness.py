"""Resolve Gunicorn's class settings from the final module namespace."""

from __future__ import annotations

import ast
from pathlib import Path

from skylos.analysis.control_flow import evaluate_static_bool
from skylos.deadcode._reachability_bindings import bound_names
from skylos.deadcode.web_framework_ast import _assigned, _dict_values, _main_guard

_CLASS_SETTINGS = ("worker_class", "logger_class")
_UNKNOWN = object()
_UNRESOLVED = frozenset({_UNKNOWN})


def is_gunicorn_config_path(filename, *, conventional=False):
    stem = Path(str(filename)).stem.lower().replace(".", "_").replace("-", "_")
    if stem in {"gunicorn", "gunicorn_conf", "gunicorn_config"}:
        return True
    # Variant filenames are a hint for local settings and hooks, insufficient
    # on their own to make another module's class a framework entry point.
    parts = set(stem.split("_"))
    return not conventional and "gunicorn" in parts and bool(parts & {"conf", "config"})


def _lookup(node):
    if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
        return node.value, node.slice, None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and not node.keywords
        and 1 <= len(node.args) <= 2
    ):
        default = node.args[1] if len(node.args) == 2 else None
        return node.func.value, node.args[0], default
    return None


def _escaped_names(tree):
    """A literal dictionary stays known only if every use is a read lookup."""
    reads = set()
    lookups = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            reads.add(node)
        lookup = _lookup(node)
        if lookup is not None:
            lookups.add(lookup[0])
    return {node.id for node in reads - lookups}


def _bound_literal(node, bindings, *, truth=False):
    if not isinstance(node, ast.Name):
        return node
    values = bindings.get(node.id)
    if not isinstance(values, frozenset) or _UNKNOWN in values:
        return node
    if truth:
        values = {bool(value) for value in values}
    if len(values) == 1:
        return ast.Constant(value=next(iter(values)))
    return node


def _comparison(node, bindings):
    # Sets of possible values conflate equal numbers and booleans, so their
    # identity is not known even when only one value remains.
    if any(isinstance(op, (ast.Is, ast.IsNot)) for op in node.ops):
        return node
    return ast.Compare(
        left=_bound_literal(node.left, bindings),
        ops=node.ops,
        comparators=[_bound_literal(c, bindings) for c in node.comparators],
    )


def _bound_test(node, bindings):
    if _main_guard(node):
        return ast.Constant(value=False)
    if isinstance(node, ast.Compare):
        return _comparison(node, bindings)
    if isinstance(node, ast.BoolOp):
        return ast.BoolOp(
            op=node.op, values=[_bound_test(v, bindings) for v in node.values]
        )
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return ast.UnaryOp(op=node.op, operand=_bound_test(node.operand, bindings))
    return _bound_literal(node, bindings, truth=True)


def _condition(node, bindings):
    return evaluate_static_bool(_bound_test(node, bindings))


def _table(node, bindings):
    if isinstance(node, ast.Name):
        table = bindings.get(node.id)
        return table if isinstance(table, dict) else None
    literal = _dict_values(node)
    if literal is not None:
        return {key: _values(value, bindings) for key, value in literal.items()}
    return None


def _selected(lookup, bindings):
    owner, key, default = lookup
    table = _table(owner, bindings)
    if table is None:
        return _UNRESOLVED
    fallback = _values(default, bindings)
    values = set()
    for index in _values(key, bindings):
        if not isinstance(index, str):
            values.add(_UNKNOWN)
        else:
            values.update(table.get(index, fallback))
    return frozenset(values)


def _conditional_values(node, bindings):
    truth = _condition(node.test, bindings)
    if truth is not None:
        return _values(node.body if truth else node.orelse, bindings)
    return _values(node.body, bindings) | _values(node.orelse, bindings)


def _values(node, bindings):
    if isinstance(node, ast.Constant):
        return frozenset({node.value})
    if isinstance(node, ast.Name):
        value = bindings.get(node.id)
        return value if isinstance(value, frozenset) else _UNRESOLVED
    if isinstance(node, ast.Compare):
        truth = _condition(node, bindings)
        return _UNRESOLVED if truth is None else frozenset({truth})
    if isinstance(node, ast.IfExp):
        return _conditional_values(node, bindings)
    lookup = _lookup(node)
    return _selected(lookup, bindings) if lookup is not None else _UNRESOLVED


def _forget(node, bindings):
    writes = bound_names((node,)).counts
    if "*" in writes:
        bindings.clear()
    for name in writes:
        bindings.pop(name, None)


def _branch(statement, bindings, escaped):
    _forget(statement.test, bindings)
    truth = _condition(statement.test, bindings)
    if truth is not None:
        chosen = statement.body if truth else statement.orelse
        return _execute(chosen, bindings, escaped)
    left = _execute(statement.body, bindings.copy(), escaped)
    right = _execute(statement.orelse, bindings, escaped)
    if left is None:
        return right
    if right is None:
        return left
    merged = {}
    for name in left.keys() | right.keys():
        a, b = left.get(name, _UNRESOLVED), right.get(name, _UNRESOLVED)
        if a is b:
            merged[name] = a
        elif isinstance(a, frozenset) and isinstance(b, frozenset):
            merged[name] = a | b
    return merged


def _bind(statement, bindings, escaped):
    targets, value = _assigned(statement)
    if targets and value is None:
        return
    if not all(isinstance(target, ast.Name) for target in targets):
        targets = ()
    names = {target.id for target in targets}
    if not names:
        _forget(statement, bindings)
        return
    # A named expression in the RHS may rebind a name used by a later test.
    _forget(value, bindings)
    if isinstance(value, ast.Dict):
        result = None if names & escaped else _table(value, bindings)
    else:
        result = _values(value, bindings)
    _forget(statement, bindings)
    if result is not None:
        bindings.update(dict.fromkeys(names, result))


def _execute(statements, bindings, escaped):
    for statement in statements:
        if isinstance(statement, ast.Raise):
            return None
        if isinstance(statement, ast.If):
            bindings = _branch(statement, bindings, escaped)
            if bindings is None:
                return None
            continue
        _bind(statement, bindings, escaped)
    return bindings


def _dotted_names(values):
    if not isinstance(values, frozenset):
        return
    for value in values:
        if not isinstance(value, str):
            continue
        path = value.strip()
        if "." in path and all(part.isidentifier() for part in path.split(".")):
            yield path


def _multiple_threads(count):
    if isinstance(count, (str, bytes)):
        try:
            count = int(count, 0)
        except ValueError:
            return False
    return isinstance(count, int) and count > 1


def _class_paths(tree):
    bindings = _execute(tree.body, {}, _escaped_names(tree)) or {}
    threads = bindings.get("threads")
    # Config.worker_class substitutes gthread for SyncWorker with multiple threads.
    threaded = isinstance(threads, frozenset) and all(map(_multiple_threads, threads))
    for setting in _CLASS_SETTINGS:
        for path in _dotted_names(bindings.get(setting)):
            if setting == "worker_class" and threaded and path.endswith("SyncWorker"):
                continue
            yield path


def _import_candidates(config, root, paths):
    """A relative config can be loaded from a nested service or the scan root."""
    from skylos.deadcode.framework_liveness import _module_name

    for directory in config.parents:
        prefix = _module_name(directory / "__init__.py", root)
        for path in paths:
            yield f"{prefix}.{path}" if prefix else path
        if directory == root:
            break


def find_gunicorn_class_targets(index, parsed_files, root):
    for source in parsed_files:
        if not is_gunicorn_config_path(source.path, conventional=True):
            continue
        paths = sorted(set(_class_paths(source.tree)))
        if not paths:
            continue
        for name in _import_candidates(index._resolve_path(source.path), root, paths):
            definition = index.class_or_function(name)
            if getattr(definition, "type", None) == "class":
                yield definition
