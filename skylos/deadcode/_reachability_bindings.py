"""Lexical bindings used by the conservative Python reachability pass."""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from weakref import WeakKeyDictionary

Binding = tuple[str, str]
Bindings = dict[str, Binding | None]
FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)
MODULE_BINDING = "module"
QUALIFIED_BINDING = "qualified"


def namespace_name(class_name: str, name: str) -> str:
    prefix = class_name.lstrip("_")
    if prefix and name.startswith("__") and not name.endswith("__"):
        return f"_{prefix}{name}"
    return name


class ScopeBindings(dict):
    """Bindings in a lexical scope, including Python's class-name mangling."""

    __slots__ = ("class_name", "_prefix")

    def __init__(self, values=(), *, class_name: str = "") -> None:
        super().__init__()
        self.class_name = class_name
        prefix = class_name.lstrip("_")
        self._prefix = f"_{prefix}" if prefix else ""
        if values:
            self.update(values)

    def __contains__(self, name):
        if (
            self._prefix
            and isinstance(name, str)
            and name.startswith("__")
            and not name.endswith("__")
        ):
            name = self._prefix + name
        return dict.__contains__(self, name)

    def __getitem__(self, name):
        if (
            self._prefix
            and isinstance(name, str)
            and name.startswith("__")
            and not name.endswith("__")
        ):
            name = self._prefix + name
        return dict.__getitem__(self, name)

    def __setitem__(self, name, value):
        if (
            self._prefix
            and isinstance(name, str)
            and name.startswith("__")
            and not name.endswith("__")
        ):
            name = self._prefix + name
        dict.__setitem__(self, name, value)

    def get(self, name, default=None):
        if (
            self._prefix
            and isinstance(name, str)
            and name.startswith("__")
            and not name.endswith("__")
        ):
            name = self._prefix + name
        return dict.get(self, name, default)

    def update(self, values):
        if not self._prefix or (
            isinstance(values, ScopeBindings) and values._prefix == self._prefix
        ):
            dict.update(self, values)
            return
        items = values.items() if isinstance(values, dict) else dict(values).items()
        prefix = self._prefix
        for name, value in items:
            if (
                isinstance(name, str)
                and name.startswith("__")
                and not name.endswith("__")
            ):
                dict.__setitem__(self, prefix + name, value)
            else:
                dict.__setitem__(self, name, value)

    def copy(self):
        cloned = ScopeBindings.__new__(ScopeBindings)
        cloned.class_name = self.class_name
        cloned._prefix = self._prefix
        dict.update(cloned, self)
        return cloned


@dataclass
class ModuleInfo:
    path: Path
    tree: ast.Module
    names: set[str] = field(default_factory=set)
    bindings: Bindings = field(default_factory=dict)
    functions: dict[int, str] = field(default_factory=dict)
    optional_imports: Bindings = field(default_factory=dict)
    source: str | None = field(default=None, compare=False, repr=False)


class BoundNames(ast.NodeVisitor):
    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.scope_writes = False

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.counts[node.id] += 1

    def visit_FunctionDef(self, node: FunctionNode) -> None:
        self.counts[node.name] += 1
        for expression in [
            *node.decorator_list,
            *default_expressions(node.args),
            *(arg.annotation for arg in argument_nodes(node.args) if arg.annotation),
            *([node.returns] if node.returns else []),
        ]:
            self.visit(expression)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.counts[node.name] += 1
        for expression in [
            *node.decorator_list,
            *node.bases,
            *(keyword.value for keyword in node.keywords),
        ]:
            self.visit(expression)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        # Defaults execute here; assignments in the deferred body do not.
        for expression in default_expressions(node.args):
            self.visit(expression)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.counts[alias.asname or alias.name.split(".")[0]] += 1

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            self.counts[alias.asname or alias.name] += 1

    def visit_Global(self, node: ast.Global | ast.Nonlocal) -> None:
        self.scope_writes = True
        self.counts.update(node.names)

    visit_Nonlocal = visit_Global

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.counts[node.name] += 1
        self.generic_visit(node)

    def visit_MatchAs(self, node: ast.MatchAs | ast.MatchStar) -> None:
        if node.name:
            self.counts[node.name] += 1
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self.counts[node.rest] += 1
        self.generic_visit(node)


_BOUND_NAMES_CACHE: WeakKeyDictionary[
    ast.AST, dict[tuple[ast.AST, ...], tuple[dict[str, int], bool]]
] = WeakKeyDictionary()


_LEAF_AST_TYPES = (
    ast.Constant,
    ast.expr_context,
    ast.operator,
    ast.unaryop,
    ast.cmpop,
    ast.boolop,
    ast.Pass,
    ast.Break,
    ast.Continue,
)


def _push_non_leaf_children(node: ast.AST, stack: list[ast.AST]) -> None:
    for field_name in node._fields:
        value = getattr(node, field_name, None)
        if isinstance(value, list):
            stack.extend(
                item
                for item in value
                if isinstance(item, ast.AST) and not isinstance(item, _LEAF_AST_TYPES)
            )
            continue
        if isinstance(value, ast.AST) and not isinstance(value, _LEAF_AST_TYPES):
            stack.append(value)


def _collect_func_def(node, counts: Counter[str], stack: list[ast.AST]) -> bool:
    counts[node.name] += 1
    stack.extend(node.decorator_list)
    stack.extend(default_expressions(node.args))
    for arg in argument_nodes(node.args):
        if arg.annotation is not None:
            stack.append(arg.annotation)
    if node.returns is not None:
        stack.append(node.returns)
    return False


def _collect_class_def(node, counts: Counter[str], stack: list[ast.AST]) -> bool:
    counts[node.name] += 1
    stack.extend(node.decorator_list)
    stack.extend(node.bases)
    for keyword in node.keywords:
        stack.append(keyword.value)
    return False


def _collect_lambda(node, _counts: Counter[str], stack: list[ast.AST]) -> bool:
    stack.extend(default_expressions(node.args))
    return False


def _collect_import(node, counts: Counter[str], _stack: list[ast.AST]) -> bool:
    for alias in node.names:
        counts[alias.asname or alias.name.split(".", 1)[0]] += 1
    return False


def _collect_import_from(node, counts: Counter[str], _stack: list[ast.AST]) -> bool:
    for alias in node.names:
        counts[alias.asname or alias.name] += 1
    return False


def _collect_scope_decl(node, counts: Counter[str], _stack: list[ast.AST]) -> bool:
    counts.update(node.names)
    return True


def _collect_named_binder(node, counts: Counter[str], stack: list[ast.AST]) -> bool:
    if node.name:
        counts[node.name] += 1
    _push_non_leaf_children(node, stack)
    return False


def _collect_match_mapping(node, counts: Counter[str], stack: list[ast.AST]) -> bool:
    if node.rest:
        counts[node.rest] += 1
    _push_non_leaf_children(node, stack)
    return False


_BOUND_NAME_HANDLERS = {
    ast.FunctionDef: _collect_func_def,
    ast.AsyncFunctionDef: _collect_func_def,
    ast.ClassDef: _collect_class_def,
    ast.Lambda: _collect_lambda,
    ast.Import: _collect_import,
    ast.ImportFrom: _collect_import_from,
    ast.Global: _collect_scope_decl,
    ast.Nonlocal: _collect_scope_decl,
    ast.ExceptHandler: _collect_named_binder,
    ast.MatchAs: _collect_named_binder,
    ast.MatchStar: _collect_named_binder,
    ast.MatchMapping: _collect_match_mapping,
}


def _collect_bound_names(nodes: Sequence[ast.AST]) -> tuple[dict[str, int], bool]:
    counts: Counter[str] = Counter()
    scope_writes = False
    stack = list(nodes)
    handlers = _BOUND_NAME_HANDLERS
    leaf_types = _LEAF_AST_TYPES
    while stack:
        node = stack.pop()
        node_type = type(node)
        if node_type is ast.Name:
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                counts[node.id] += 1
            continue
        if isinstance(node, leaf_types):
            continue
        handler = handlers.get(node_type)
        if handler is not None:
            if handler(node, counts, stack):
                scope_writes = True
            continue
        _push_non_leaf_children(node, stack)
    return dict(counts), scope_writes


def _cached_bound_names(
    node_list: Sequence[ast.AST],
) -> tuple[dict[str, int], bool]:
    first = node_list[0]
    rest = tuple(node_list[1:])
    can_cache = isinstance(first, ast.AST) and not any(n is first for n in rest)
    if not can_cache:
        return _collect_bound_names(node_list)
    bucket = _BOUND_NAMES_CACHE.get(first)
    if bucket is not None and rest in bucket:
        return bucket[rest]
    result = _collect_bound_names(node_list)
    if bucket is None:
        bucket = {}
        _BOUND_NAMES_CACHE[first] = bucket
    bucket[rest] = result
    return result


def bound_names(nodes: Iterable[ast.AST], *, class_name: str = "") -> BoundNames:
    node_list = nodes if isinstance(nodes, (list, tuple)) else list(nodes)
    if not node_list:
        return BoundNames()
    raw_counts, scope_writes = _cached_bound_names(node_list)
    collector = BoundNames()
    collector.scope_writes = scope_writes
    if class_name:
        counts: Counter[str] = Counter()
        for name, count in raw_counts.items():
            counts[namespace_name(class_name, name)] += count
        collector.counts = counts
    else:
        collector.counts = Counter(raw_counts)
    return collector


def relative_parent(node: ast.ImportFrom, module: ModuleInfo) -> str | None:
    identities = {name for name in module.names if name}
    if len(identities) != 1:
        return None
    identity = next(iter(identities))
    package = (
        identity if module.path.name == "__init__.py" else identity.rpartition(".")[0]
    )
    parts = package.split(".") if package else []
    if node.level > len(parts):
        return None
    prefix = parts[: len(parts) - node.level + 1]
    if node.module:
        prefix.append(node.module)
    return ".".join(prefix)


def import_bindings(node: ast.Import | ast.ImportFrom, module: ModuleInfo) -> Bindings:
    if isinstance(node, ast.Import):
        return {_import_name(alias): _import_target(alias) for alias in node.names}
    parent = relative_parent(node, module) if node.level else node.module or ""
    return _from_imports(node, parent)


def _module_level_statements(tree: ast.Module) -> Iterable[ast.stmt]:
    pending: list[ast.AST] = list(tree.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (*FUNCTION_NODES, ast.ClassDef)):
            continue
        if isinstance(node, ast.stmt):
            yield node
        pending.extend(ast.iter_child_nodes(node))


def _none_assigned_names(node: ast.stmt) -> list[str]:
    if isinstance(node, ast.Assign):
        targets, value = node.targets, node.value
    elif isinstance(node, ast.AnnAssign):
        targets, value = [node.target], node.value
    else:
        return []
    if not (isinstance(value, ast.Constant) and value.value is None):
        return []
    return [target.id for target in targets if isinstance(target, ast.Name)]


def optional_import_bindings(module: ModuleInfo, counts: Counter[str]) -> Bindings:
    """Module names that hold one imported object or None, and nothing else.

    ``try: import x as name`` with ``except ImportError: name = None`` leaves
    exactly those two values. None exposes no project definition, so a lookup
    on the name can only reach the import.
    """
    imported: dict[str, list[Binding | None]] = {}
    explained: Counter[str] = Counter()
    for node in _module_level_statements(module.tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for name, binding in import_bindings(node, module).items():
                imported.setdefault(name, []).append(binding)
                explained[name] += 1
        explained.update(_none_assigned_names(node))
    return {
        name: bindings[0]
        for name, bindings in imported.items()
        if bindings[0] is not None
        and len(set(bindings)) == 1
        and explained[name] == counts[name]
    }


def _from_imports(node: ast.ImportFrom, parent: str | None) -> Bindings:
    if parent is None:
        return {alias.asname or alias.name: None for alias in node.names}
    return {
        alias.asname or alias.name: (QUALIFIED_BINDING, f"{parent}.{alias.name}")
        for alias in node.names
        if alias.name != "*"
    }


def _import_name(alias: ast.alias) -> str:
    return alias.asname or alias.name.split(".")[0]


def _import_target(alias: ast.alias) -> Binding:
    return (MODULE_BINDING, alias.name if alias.asname else alias.name.split(".")[0])


def argument_nodes(arguments: ast.arguments) -> list[ast.arg]:
    named = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
    return named + [
        arg for arg in (arguments.vararg, arguments.kwarg) if arg is not None
    ]


def default_expressions(arguments: ast.arguments) -> list[ast.expr]:
    return [
        *arguments.defaults,
        *(value for value in arguments.kw_defaults if value is not None),
    ]


def function_bindings(
    node: FunctionNode, module: ModuleInfo, *, class_name: str = ""
) -> tuple[Bindings, bool]:
    names = bound_names(node.body, class_name=class_name)
    parameters = {
        namespace_name(class_name, arg.arg) for arg in argument_nodes(node.args)
    }
    local = ScopeBindings(
        dict.fromkeys(names.counts.keys() | parameters), class_name=class_name
    )
    for statement in node.body:
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            local.update(
                _stable_imports(statement, module, names.counts, parameters, class_name)
            )
    return local, names.scope_writes


def _stable_imports(
    statement: ast.Import | ast.ImportFrom,
    module: ModuleInfo,
    counts: Counter[str],
    parameters: set[str],
    class_name: str = "",
) -> Bindings:
    return {
        name: value
        for name, value in import_bindings(statement, module).items()
        if counts[namespace_name(class_name, name)] == 1
        and namespace_name(class_name, name) not in parameters
    }


def glob_literal(text: str) -> str:
    """``text`` as an fnmatch pattern that matches only itself."""
    return text.replace("[", "[[]").replace("*", "[*]").replace("?", "[?]")
