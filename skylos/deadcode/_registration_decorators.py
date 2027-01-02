"""Decorator factories and tag/collector contracts discovered in source."""

from __future__ import annotations
import ast
from pathlib import Path
from typing import Any, Sequence
from skylos.deadcode.python_ast import ParsedPythonFile, parsed_source
from skylos.deadcode._registration_common import (
    _FUNCTION_NODES,
    _child_stmt_blocks,
    _resolved,
    _first_param,
    _iter_all_statements,
    _iter_own_statements,
    _own_body_nodes,
    _import_aliases,
    _decorator_reference,
)
from skylos.visitors.registration_decorators import (
    collect_local_registration_decorators,
)

_MAX_ALIAS_HOPS = 8


def _module_string_constants(tree: ast.Module) -> dict[str, str]:
    constants: dict[str, str] = {}
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            constants[stmt.targets[0].id] = stmt.value.value
    return constants


def _key_value(node: ast.AST, constants: dict[str, str]) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return constants.get(node.id)
    return None


def _returns_param_in_own_stmts(
    node: ast.FunctionDef | ast.AsyncFunctionDef, param: str
) -> bool:
    stack: list[ast.stmt] = list(reversed(node.body))
    while stack:
        stmt = stack.pop()
        if isinstance(stmt, ast.Return):
            if isinstance(stmt.value, ast.Name) and stmt.value.id == param:
                return True
            continue
        if isinstance(stmt, (*_FUNCTION_NODES, ast.ClassDef)):
            continue
        for block in _child_stmt_blocks(stmt):
            stack.extend(reversed(block))
    return False


def _tag_keys_on_param(
    node: ast.FunctionDef | ast.AsyncFunctionDef, constants: dict[str, str]
) -> set[str]:
    param = _first_param(node)
    if param is None or not _returns_param_in_own_stmts(node, param):
        return set()
    keys: set[str] = set()
    for child in _own_body_nodes(node):
        if (
            isinstance(child, ast.Call)
            and isinstance(child.func, ast.Name)
            and child.func.id == "setattr"
            and len(child.args) == 3
            and isinstance(child.args[0], ast.Name)
            and child.args[0].id == param
        ):
            key = _key_value(child.args[1], constants)
            if key:
                keys.add(key)
        elif isinstance(child, (ast.Assign, ast.AnnAssign)):
            if isinstance(child, ast.Assign):
                targets = child.targets
            else:
                targets = [child.target]
            for target in targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id == param
                ):
                    keys.add(target.attr)
    return keys


def _tagging_keys(
    node: ast.FunctionDef | ast.AsyncFunctionDef, constants: dict[str, str]
) -> set[str]:
    """Keys a decorator (or a decorator factory, at any depth) tags with."""
    keys = _tag_keys_on_param(node, constants)
    if keys:
        return keys
    nested: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    returned_names: list[str] = []
    for stmt in _iter_own_statements(node.body):
        if isinstance(stmt, _FUNCTION_NODES):
            nested[stmt.name] = stmt
        elif isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Name):
            returned_names.append(stmt.value.id)
    if not nested or not returned_names:
        return keys
    for name in returned_names:
        if name in nested:
            keys |= _tagging_keys(nested[name], constants)
    return keys


def _target_names(target: ast.AST) -> frozenset[str]:
    names: set[str] = set()
    for node in ast.walk(target):
        if isinstance(node, ast.Name):
            names.add(node.id)
    return frozenset(names)


def _walk_comprehension_generators(
    generators: Sequence[ast.comprehension],
    active: frozenset[str],
    walk,
) -> frozenset[str]:
    elt_active = active
    for generator in generators:
        walk(generator.target, active)
        walk(generator.iter, active)
        gen_names = _target_names(generator.target)
        if gen_names:
            elt_active = elt_active | gen_names
            if_active = active | gen_names
        else:
            if_active = active
        for cond in generator.ifs:
            walk(cond, if_active)
    return elt_active


def _record_collected_call(
    node: ast.Call, active: frozenset[str], constants: dict[str, str], keys: set[str]
) -> None:
    if (
        isinstance(node.func, ast.Name)
        and node.func.id in {"getattr", "hasattr"}
        and len(node.args) >= 2
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id in active
    ):
        key = _key_value(node.args[1], constants)
        if key:
            keys.add(key)


def _walk_for_collected_keys(
    node: ast.For | ast.AsyncFor,
    active: frozenset[str],
    walk_fn,
) -> None:
    walk_fn(node.target, active)
    walk_fn(node.iter, active)
    body_active = active | _target_names(node.target)
    for stmt in node.body:
        walk_fn(stmt, body_active)
    for stmt in node.orelse:
        walk_fn(stmt, active)


_LEAF_WALK_TYPES = (
    ast.Name,
    ast.Constant,
    ast.Load,
    ast.Store,
    ast.Del,
    ast.Pass,
    ast.Break,
    ast.Continue,
    ast.operator,
    ast.unaryop,
    ast.cmpop,
    ast.boolop,
)


def _walk_non_leaf_children(node: ast.AST, active: frozenset[str], walk) -> None:
    for field_name in node._fields:
        value = getattr(node, field_name, None)
        if isinstance(value, list):
            for item in value:
                if isinstance(item, ast.AST) and not isinstance(item, _LEAF_WALK_TYPES):
                    walk(item, active)
            continue
        if isinstance(value, ast.AST) and not isinstance(value, _LEAF_WALK_TYPES):
            walk(value, active)


def _collected_keys(tree: ast.Module, constants: dict[str, str]) -> set[str]:
    keys: set[str] = set()

    def walk(node: ast.AST, active: frozenset[str]) -> None:
        if isinstance(node, _LEAF_WALK_TYPES):
            return
        if active and isinstance(node, ast.Call):
            _record_collected_call(node, active, constants, keys)
        if isinstance(node, (ast.For, ast.AsyncFor)):
            _walk_for_collected_keys(node, active, walk)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            walk(node.elt, _walk_comprehension_generators(node.generators, active, walk))
            return
        if isinstance(node, ast.DictComp):
            elt_active = _walk_comprehension_generators(node.generators, active, walk)
            walk(node.key, elt_active)
            walk(node.value, elt_active)
            return
        _walk_non_leaf_children(node, active, walk)

    walk(tree, frozenset())
    return keys


def find_registered_decorator_targets(
    definitions: dict[str, Any],
    parsed_files: Sequence[ParsedPythonFile],
    module_names: dict[str, str] | None = None,
) -> list[Any]:
    resolved_files: dict[str, str] = {}
    modules_by_file = {}
    for path, name in (module_names or {}).items():
        modules_by_file[_resolved(path, resolved_files)] = name

    decorated_files: list[
        tuple[ParsedPythonFile, str, str, dict[str, str], dict[str, str], list[ast.AST]]
    ] = []
    parsed_meta = []
    collected: set[str] = set()
    aliases: dict[str, str] = {}
    for parsed in parsed_files:
        file_key = _resolved(parsed.path, resolved_files)
        module = modules_by_file.get(file_key, "")
        names, modules = _import_aliases(parsed.tree, module or None, parsed.path)
        if module:
            for local, target in names.items():
                aliases[f"{module}.{local}"] = target
        source = parsed_source(parsed)
        decorated_nodes: list[ast.AST] = []
        if source is None or "@" in source:
            for stmt in _iter_all_statements(parsed.tree):
                if isinstance(stmt, _FUNCTION_NODES) and stmt.decorator_list:
                    decorated_nodes.append(stmt)
        if decorated_nodes:
            decorated_files.append(
                (parsed, file_key, module, names, modules, decorated_nodes)
            )
        parsed_meta.append((parsed, module, source))
    if not decorated_files:
        return []

    constants_by_tree: dict[int, dict[str, str]] = {}
    for parsed, _module, source in parsed_meta:
        if source is None or (
            "for" in source and ("getattr" in source or "hasattr" in source)
        ):
            constants = _module_string_constants(parsed.tree)
            constants_by_tree[id(parsed.tree)] = constants
            collected |= _collected_keys(parsed.tree, constants)

    registration: dict[str, set[str]] = {}
    tagging: dict[str, dict[str, set[str]]] = {}
    for parsed, module, _source in parsed_meta:
        def qualified(name: str) -> str:
            if module:
                return f"{module}.{name}"
            return name

        for name in collect_local_registration_decorators(parsed.tree):
            registration.setdefault(name, set()).add(qualified(name))
        if not collected:
            continue
        constants = constants_by_tree.get(id(parsed.tree))
        if constants is None:
            constants = _module_string_constants(parsed.tree)
        local_tagging: dict[str, set[str]] = {}
        for stmt in parsed.tree.body:
            if isinstance(stmt, _FUNCTION_NODES):
                keys = _tagging_keys(stmt, constants)
                if keys:
                    local_tagging[stmt.name] = keys
            elif (
                isinstance(stmt, ast.Assign)
                and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
            ):
                value = stmt.value
                while isinstance(value, ast.Call):
                    value = value.func
                if isinstance(value, ast.Name) and value.id in local_tagging:
                    local_tagging[stmt.targets[0].id] = local_tagging[value.id]
        for name, keys in local_tagging.items():
            tagging.setdefault(name, {})[qualified(name)] = keys

    live_tagging: dict[str, set[str]] = {}
    for leaf, entries in tagging.items():
        for qualified_name, keys in entries.items():
            if keys & collected:
                live_tagging.setdefault(leaf, set()).add(qualified_name)
    factories: dict[str, set[str]] = {}
    for source_map in (registration, live_tagging):
        for leaf, qualified_names in source_map.items():
            factories.setdefault(leaf, set()).update(qualified_names)
    if not factories:
        return []
    known = set()
    for names in factories.values():
        known.update(names)

    def resolve(name: str | None) -> str | None:
        for _ in range(_MAX_ALIAS_HOPS):
            if name is None or name in known:
                return name
            name = aliases.get(name)
        return None

    defs_by_line: dict[tuple[str, int], Any] = {}
    for defn in definitions.values():
        if getattr(defn, "type", None) not in {"function", "method"}:
            continue
        try:
            filename = getattr(defn, "filename", "")
            line = int(getattr(defn, "line", 0) or 0)
        except (TypeError, ValueError):
            continue
        defs_by_line.setdefault((_resolved(filename, resolved_files), line), defn)

    targets: list[Any] = []
    seen: set[int] = set()
    for _parsed, file_key, module, names, modules, decorated_nodes in decorated_files:
        for node in decorated_nodes:
            for decorator in node.decorator_list:
                leaf, qualified_name = _decorator_reference(
                    decorator, names, modules, module
                )
                candidates = factories.get(leaf)
                if not candidates:
                    continue
                if module_names:
                    if resolve(qualified_name) is None:
                        continue
                elif len(candidates) != 1:
                    continue
                defn = defs_by_line.get((file_key, node.lineno))
                if defn is not None and id(defn) not in seen:
                    seen.add(id(defn))
                    targets.append(defn)
                break
    return targets
