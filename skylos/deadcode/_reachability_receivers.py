"""Source-defined classes and stable receiver bindings for reachability.

Unknown values stay unknown. Legacy inferred type names are deliberately not
used as proof of an object's runtime class.
"""

from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from pathlib import Path

from skylos.deadcode._reachability_bindings import (
    FUNCTION_NODES,
    Bindings,
    ModuleInfo,
    ScopeBindings,
    argument_nodes,
    bound_names,
    function_bindings,
    namespace_name as _namespace_name,
)

if TYPE_CHECKING:
    from skylos.deadcode._reachability_graph import SourceIndex

CLASS_BINDING = "class"
INSTANCE_BINDING = "instance"
RECEIVER_BINDINGS = {CLASS_BINDING, INSTANCE_BINDING}
_BENIGN_METHOD_DECORATORS = frozenset({"staticmethod", "classmethod", "property"})
_DYNAMIC_CLASS_DUNDERS = frozenset(
    {
        "__new__",
        "__getattr__",
        "__getattribute__",
        "__setattr__",
        "__delattr__",
    }
)


@dataclass
class ClassInfo:
    key: str
    definition: Any
    node: ast.ClassDef
    module: ModuleInfo
    methods: dict[str, str]
    decorated_methods: dict[int, frozenset[str]] | None = None


def _is_plain_bases(
    bases: list[ast.expr], module_counts: Counter[str] | None
) -> bool:
    if not bases:
        return True
    if (
        len(bases) == 1
        and isinstance(bases[0], ast.Name)
        and bases[0].id == "object"
        and not (module_counts and module_counts.get("object", 0))
    ):
        return True
    return False


def _benign_method_decorators(
    statement: ast.FunctionDef | ast.AsyncFunctionDef,
    module_counts: Counter[str] | None,
) -> frozenset[str] | None:
    if not statement.decorator_list:
        return frozenset()
    names = set()
    for decorator in statement.decorator_list:
        if not isinstance(decorator, ast.Name):
            return None
        if decorator.id not in _BENIGN_METHOD_DECORATORS:
            return None
        if module_counts and module_counts.get(decorator.id, 0):
            return None
        names.add(decorator.id)
    return frozenset(names)


def _is_literal_class_statement(statement: ast.stmt) -> bool:
    if isinstance(statement, ast.Pass):
        return True
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant):
        return True
    if isinstance(statement, ast.AnnAssign) and statement.value is None:
        return True
    if isinstance(statement, (ast.Assign, ast.AnnAssign)):
        # Executable class namespace expressions can install descriptors or
        # mutate methods. Literal state has no such execution effects.
        try:
            ast.literal_eval(statement.value)
        except (ValueError, TypeError, SyntaxError, RecursionError):
            return False
        return True
    return False


def _plain_class(
    node: ast.ClassDef, module_counts: Counter[str] | None = None
) -> bool:
    if (
        not _is_plain_bases(node.bases, module_counts)
        or node.keywords
        or node.decorator_list
    ):
        return False
    for statement in node.body:
        if isinstance(statement, FUNCTION_NODES):
            if statement.name in _DYNAMIC_CLASS_DUNDERS:
                return False
            if _benign_method_decorators(statement, module_counts) is None:
                return False
        elif not _is_literal_class_statement(statement):
            return False
    return True


def bind_classes(index: SourceIndex, definitions: Any) -> None:
    locations = {
        (Path(d.filename).resolve(), d.line, d.simple_name, d.type): (key, d)
        for key, d in definitions.items()
        if d.type in {"class", "method"}
    }
    for module in index.modules.values():
        counts = bound_names(module.tree.body).counts
        for node in module.tree.body:
            if not isinstance(node, ast.ClassDef) or counts[node.name] != 1:
                continue
            _bind_class(index, module, node, locations, counts)
    _bind_class_subclasses(index, locations)


def _register_class_methods(
    index: SourceIndex,
    module: ModuleInfo,
    node: ast.ClassDef,
    class_key: str,
    locations: dict,
    members: Counter[str],
    module_counts: Counter[str] | None,
) -> tuple[dict[str, str], dict[int, frozenset[str]]]:
    methods: dict[str, str] = {}
    decorated: dict[int, frozenset[str]] = {}
    for member in node.body:
        if not isinstance(member, FUNCTION_NODES) or members[member.name] != 1:
            continue
        dec_names = _benign_method_decorators(member, module_counts) or frozenset()
        if dec_names:
            decorated[member.lineno] = dec_names
            continue
        match = locations.get((module.path, member.lineno, member.name, "method"))
        if match is None:
            continue
        method_key, method = match
        methods[member.name] = method_key
        methods[_namespace_name(node.name, member.name)] = method_key
        index.candidates[method_key] = method
        index.by_location[module.path, member.lineno] = method_key
        index.by_name[method.name].append(method_key)
        index.by_simple_name[method.simple_name].add(method_key)
        index.initial_references[method_key] = method.references
        index.method_classes[method_key] = class_key
        module.functions[member.lineno] = method_key
    return methods, decorated


def _bind_class(
    index: SourceIndex,
    module: ModuleInfo,
    node: ast.ClassDef,
    locations: dict,
    module_counts: Counter[str] | None = None,
) -> None:
    entry = locations.get((module.path, node.lineno, node.name, "class"))
    if entry is None or not _plain_class(node, module_counts):
        return
    key, definition = entry
    members = bound_names(node.body).counts
    namespace: Counter[str] = Counter()
    for name, count in members.items():
        namespace[_namespace_name(node.name, name)] += count
    if any(count > 1 for count in namespace.values()):
        # Python mangles private names before binding the class
        # namespace. A raw spelling can overwrite a private method.
        return
    methods, decorated_methods = _register_class_methods(
        index, module, node, key, locations, members, module_counts
    )
    index.classes[key] = ClassInfo(
        key, definition, node, module, methods, decorated_methods
    )
    index.class_locations[module.path, node.lineno] = key
    module.bindings[node.name] = (CLASS_BINDING, key)


def _base_leaf_name(base: ast.expr) -> str | None:
    if isinstance(base, ast.Name):
        return base.id
    if isinstance(base, ast.Attribute):
        return base.attr
    return None


def _parent_keys_for_base(
    index: SourceIndex,
    module: ModuleInfo,
    base: ast.expr,
    by_simple_class: dict[str, set[str]],
) -> set[str]:
    resolved = index.resolve(base, module, {})
    if resolved and resolved[0] == CLASS_BINDING:
        return {resolved[1]}
    leaf = _base_leaf_name(base)
    return set(by_simple_class.get(leaf, ())) if leaf else set()


def _record_module_subclasses(
    index: SourceIndex,
    module: ModuleInfo,
    locations: dict,
    by_simple_class: dict[str, set[str]],
    direct_children: dict[str, set[str]],
) -> None:
    for node in ast.walk(module.tree):
        if not isinstance(node, ast.ClassDef) or not node.bases:
            continue
        entry = locations.get((module.path, node.lineno, node.name, "class"))
        child_key = (
            entry[0]
            if entry is not None
            else f"{module.path}:{node.lineno}:{node.name}"
        )
        for base in node.bases:
            for parent_key in _parent_keys_for_base(
                index, module, base, by_simple_class
            ):
                direct_children.setdefault(parent_key, set()).add(child_key)


def _collect_direct_subclasses(
    index: SourceIndex,
    locations: dict,
    by_simple_class: dict[str, set[str]],
) -> dict[str, set[str]]:
    direct_children: dict[str, set[str]] = {}
    for module in index.modules.values():
        _record_module_subclasses(
            index, module, locations, by_simple_class, direct_children
        )
    return direct_children


def _transitive_descendants(
    root: str, direct_children: dict[str, set[str]]
) -> set[str]:
    descendants: set[str] = set()
    stack = list(direct_children.get(root, ()))
    while stack:
        child = stack.pop()
        if child in descendants:
            continue
        descendants.add(child)
        stack.extend(direct_children.get(child, ()))
    return descendants


def _bind_class_subclasses(index: SourceIndex, locations: dict) -> None:
    if not index.classes:
        return
    by_simple_class: dict[str, set[str]] = {}
    for class_key, info in index.classes.items():
        by_simple_class.setdefault(info.node.name, set()).add(class_key)
    direct_children = _collect_direct_subclasses(index, locations, by_simple_class)
    for class_key in index.classes:
        descendants = _transitive_descendants(class_key, direct_children)
        if descendants:
            index.class_subclasses[class_key] = descendants


def stable_receivers(
    index: SourceIndex,
    module: ModuleInfo,
    statements: list[ast.stmt],
    local: Bindings,
    *,
    parameters: set[str] | None = None,
) -> Bindings:
    """Resolve only unconditional, single-write assignments in this scope.

    A branch, loop, unpacking or reassignment cannot establish a receiver.
    Unknown RHS values are not filled in using annotations or naming rules.
    """
    class_name = getattr(local, "class_name", "")
    counts = bound_names(statements, class_name=class_name).counts
    protected = parameters or set()
    result = local.copy()
    for statement in statements:
        if isinstance(statement, ast.Assign):
            targets, value = statement.targets, statement.value
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            targets, value = [statement.target], statement.value
        else:
            continue
        binding = index.resolve(value, module, result)
        if not binding or binding[0] not in RECEIVER_BINDINGS:
            continue
        for target in targets:
            if (
                isinstance(target, ast.Name)
                and counts[_namespace_name(class_name, target.id)] == 1
                and _namespace_name(class_name, target.id) not in protected
            ):
                result[target.id] = binding
    return result


def function_receivers(
    index: SourceIndex, module: ModuleInfo, node: Any, enclosing: Bindings | None = None
) -> tuple[Bindings, bool]:
    key = module.functions.get(node.lineno)
    class_key = index.method_classes.get(key)
    class_name = index.scope_classes.get(key, getattr(enclosing, "class_name", ""))
    bindings, writes = function_bindings(node, module, class_name=class_name)
    local = ScopeBindings(
        enclosing if enclosing is not None and class_key is None else {},
        class_name=class_name,
    )
    local.update(bindings)
    local.update(index.local_functions.get(key, {}))
    parameters = {
        _namespace_name(class_name, arg.arg) for arg in argument_nodes(node.args)
    }
    positional = [*node.args.posonlyargs, *node.args.args]
    if class_key and positional:
        receiver = positional[0].arg
        if (
            _namespace_name(class_name, receiver)
            not in bound_names(node.body, class_name=class_name).counts
        ):
            local[receiver] = (INSTANCE_BINDING, class_key)
    if not writes:
        local = stable_receivers(index, module, node.body, local, parameters=parameters)
    return local, writes
