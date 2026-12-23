"""Link literal registrations to the mapping actually read by a plugin loader."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict

from skylos.deadcode._reachability_bindings import bound_names
from skylos.deadcode.finite_dispatch import _own_nodes, _safe_class
from skylos.deadcode.plugin_registry import (
    _collect_import_context,
    _definitions_by_name,
    _importlib_getattr_split_key,
    _plugin_target_qname,
    _reachable_live_functions,
    _split_assignment_pair,
    _split_source_var,
    _target_name,
)
from skylos.deadcode.python_proofs import qualified_name, scope_bindings


def _loader_separator(fn, ctx, bindings):
    """The same argument must supply both the module and the member."""
    args = [*fn.args.posonlyargs, *fn.args.args]
    if len(args) != 1 or fn.decorator_list:
        return None
    body = fn.body
    if isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]
    if len(body) == 1 and isinstance(body[0], ast.Try):
        if body[0].finalbody:
            return None
        body = body[0].body
    if (
        len(body) != 2
        or not isinstance(body[0], ast.Assign)
        or not isinstance(body[1], ast.Return)
    ):
        return None
    assignment, result = body[0], body[1].value
    split = assignment.value
    if len(assignment.targets) != 1 or _split_source_var(split) != args[0].arg:
        return None
    if (
        not isinstance(split.func.value, ast.Name)
        or not isinstance(result, ast.Call)
        or len(result.args) != 2
        or result.keywords
    ):
        return None
    pair = _split_assignment_pair(assignment.targets[0], split)
    if pair != _importlib_getattr_split_key(result, ctx) or pair[0] == pair[1]:
        return None
    local = scope_bindings(fn.body, bindings, fn.args)
    if (
        len(result.args[0].args) != 1
        or result.args[0].keywords
        or "getattr" in local
        or qualified_name(result.args[0].func, local) != "importlib.import_module"
    ):
        return None
    return split.args[0].value


def _item(node, receiver):
    match node:
        case ast.Subscript(
            value=ast.Attribute(value=ast.Name(id=obj), attr=field),
            slice=ast.Name(id=key),
        ) if obj == receiver:
            return field, key
    return None, None


def _reader_fields(fn, receiver, loaders):
    for node in _own_nodes(fn):
        if isinstance(node, ast.Call) and len(node.args) == 1:
            name = _target_name(node.func)
            if name in loaders:
                field, _ = _item(node.args[0], receiver)
                yield field, loaders[name]
        if not isinstance(node, ast.For) or not isinstance(node.iter, ast.Call):
            continue
        op = node.iter.func
        if not (
            isinstance(op, ast.Attribute)
            and op.attr == "items"
            and not node.iter.args
            and not node.iter.keywords
            and isinstance(op.value, ast.Attribute)
            and _target_name(op.value.value) == receiver
        ):
            continue
        _, value = _split_assignment_pair(node.target)
        if not value or bound_names(fn.body).counts[value] != 1:
            continue
        for call in _own_nodes(node):
            if isinstance(call, ast.Call) and len(call.args) == 1:
                name = _target_name(call.func)
                if name in loaders and _target_name(call.args[0]) == value:
                    yield op.value.attr, loaders[name]


def _mapping_fields(cls):
    fields = {
        stmt.targets[0].id
        for stmt in cls.body
        if isinstance(stmt, ast.Assign)
        and len(stmt.targets) == 1
        and isinstance(stmt.targets[0], ast.Name)
        and isinstance(stmt.value, ast.Dict)
        and not stmt.value.keys
    }
    if not fields or any(count > 1 for count in bound_names(cls.body).counts.values()):
        return set()
    # A mapping that escapes, is replaced, or has an unknown mutator is
    # outside this proof. Do not attempt to follow aliases to its contents.
    for parent in ast.walk(cls):
        for child in ast.iter_child_nodes(parent):
            if not isinstance(child, ast.Attribute) or child.attr not in fields:
                continue
            if isinstance(child.ctx, ast.Load) and (
                isinstance(parent, ast.Subscript)
                and parent.value is child
                or isinstance(parent, ast.Attribute)
                and parent.attr == "items"
                or isinstance(parent, ast.Compare)
                and child in parent.comparators
            ):
                continue
            fields.discard(child.attr)
    return fields


def _registration_methods(cls, loaders, active):
    fields = _mapping_fields(cls)
    readers = defaultdict(set)
    writers = {}
    calls = []
    for fn in cls.body:
        if not fields or not isinstance(fn, ast.FunctionDef):
            continue
        args = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
        counts = bound_names(fn.body).counts
        if not args or counts[args[0]]:
            continue
        receiver = args[0]
        if fn.name in active:
            local = scope_bindings(fn.body, arguments=fn.args)
            visible = {k: v for k, v in loaders.items() if k not in local}
            for field, sep in _reader_fields(fn, receiver, visible):
                readers[field].add(sep)
        for node in _own_nodes(fn):
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                field, key = _item(node.targets[0], receiver)
                value = _target_name(node.value)
                if (
                    field in fields
                    and value in args[1:]
                    and key in args[1:]
                    and not counts[value]
                    and not counts[key]
                ):
                    writers[fn.name] = field, args.index(key) - 1, args.index(value) - 1
                elif field in fields and not (
                    isinstance(node.value, ast.Call)
                    and _target_name(node.value.func) in loaders
                ):
                    fields.discard(field)
            if (
                isinstance(node, ast.Call)
                and fn.name in active
                and isinstance(node.func, ast.Attribute)
                and _target_name(node.func.value) == receiver
            ):
                calls.append(node)
    for call in calls:
        if call.func.attr not in writers:
            continue
        field, key, slot = writers[call.func.attr]
        if field not in fields or call.keywords or max(slot, key) >= len(call.args):
            continue
        if isinstance(call.args[key], ast.Constant) and not any(
            isinstance(arg, ast.Starred) for arg in call.args
        ):
            yield (field, call.args[key].value), call.args[slot], readers[field]


def _module_calls(parsed, definitions):
    """Module execution also includes calls on imported singleton objects."""
    imports = {
        (str(d.filename), d.binding_name): d.name
        for d in definitions.values()
        if d.type == "import" and not getattr(d, "import_scope", None)
    }
    called = defaultdict(set)
    for source in parsed:
        counts = bound_names(source.tree.body).counts
        for stmt in source.tree.body:
            if not isinstance(stmt, ast.Expr) or not isinstance(stmt.value, ast.Call):
                continue
            op = stmt.value.func
            if isinstance(op, ast.Attribute) and isinstance(op.value, ast.Name):
                name = op.value.id
                if counts[name] == 1 and not counts["*"]:
                    called[imports.get((str(source.path), name))].add(op.attr)
    return called


def _registered_paths(tree, prefix, loaders, reachable, module_calls):
    counts = bound_names(tree.body).counts
    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef) or counts[cls.name] != 1 or cls.bases:
            continue
        if not _safe_class(cls, {}, counts):
            continue
        active = {
            m.name
            for m in cls.body
            if isinstance(m, ast.FunctionDef)
            and f"{prefix}.{cls.name}.{m.name}" in reachable
        }
        for stmt in tree.body:
            if (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.value, ast.Call)
            ):
                name = _target_name(stmt.targets[0])
                if counts[name] == 1 and _target_name(stmt.value.func) == cls.name:
                    active.update(module_calls.get(f"{prefix}.{name}", ()))
        if active:
            registrations = list(_registration_methods(cls, loaders, active))
            counts_by_key = Counter(key for key, _, _ in registrations)
            for key, value, separators in registrations:
                if counts_by_key[key] == 1:
                    yield value, separators


def find_method_plugin_targets(definitions, parsed):
    reachable = None
    for source in parsed:
        tree = source.tree
        ctx = _collect_import_context(tree)
        if not (ctx.importlib_names or ctx.import_module_names):
            continue
        bindings = scope_bindings(tree.body)
        if "*" in bindings or "getattr" in bindings:
            continue
        counts = bound_names(tree.body).counts
        loaders = {
            fn.name: sep
            for fn in tree.body
            if isinstance(fn, ast.FunctionDef)
            and counts[fn.name] == 1
            and (sep := _loader_separator(fn, ctx, bindings))
        }
        if not loaders:
            continue
        if reachable is None:
            by_name = _definitions_by_name(definitions)
            reachable = _reachable_live_functions(definitions)
            calls = _module_calls(parsed, definitions)
        for d in by_name.values():
            if (
                d.type != "function"
                or d.simple_name not in loaders
                or str(d.filename) != str(source.path)
            ):
                continue
            prefix = d.name.rpartition(".")[0]
            for node, separators in _registered_paths(
                tree, prefix, loaders, reachable, calls
            ):
                if not isinstance(node, ast.Constant) or not isinstance(
                    node.value, str
                ):
                    continue
                if node.value != node.value.strip():
                    continue
                sep = ":" if ":" in node.value else "."
                if sep not in separators:
                    continue
                target = by_name.get(_plugin_target_qname(node.value))
                if target is not None and target.type in {"class", "function"}:
                    yield target
            break
