"""Functions a decorator hands to code outside the project.

``@factory(key)`` is ``f = factory(key)(f)``: a factory imported from a
third-party distribution receives the function object together with a key, so
it can keep the function and call it later. The standard library and the
wrapper libraries listed here only wrap. A project decorator that applies such
a registration to its argument, or to a closure over it, registers every
function it decorates; one that only wraps and returns registers nothing.
"""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from skylos.deadcode._registration_common import (
    _FUNCTION_NODES,
    _decorator_reference,
    _first_param,
    _import_aliases,
    _iter_all_statements,
    _iter_own_statements,
    _own_body_nodes,
    _resolved,
)
from skylos.deadcode._registration_owners import DecoratorOwners, only_wraps
from skylos.deadcode.python_ast import ParsedPythonFile, parsed_source
from skylos.visitors.framework_aware import (
    ROUTE_METHODS,
    WRAPPER_DECORATOR_MODULES,
    is_registration_decorator,
)
from skylos.visitors.registration_decorators import (
    _is_registration_decorator,
    _returned_local_function_names,
)

_MAX_ALIAS_HOPS = 8
_MAX_FORWARDING_ROUNDS = 4
_MAX_BASE_DEPTH = 16
_SOURCE_ROOTS = frozenset({"src", "lib", "python"})
_WRAPPER_LIBRARIES = WRAPPER_DECORATOR_MODULES | frozenset(
    {
        "aiocache",
        "asgiref",
        "async_lru",
        "backoff",
        "beartype",
        "cachetools",
        "cachier",
        "click",
        "cloup",
        "cupy",
        "cython",
        "datadog",
        "ddt",
        "ddtrace",
        "decorator",
        "deprecated",
        "deprecation",
        "django",
        "elasticapm",
        "flask_login",
        "freezegun",
        "func_timeout",
        "future",
        "hypothesis",
        "jax",
        "jinja2",
        "joblib",
        "langfuse",
        "langsmith",
        "line_profiler",
        "logfire",
        "loguru",
        "memoization",
        "memory_profiler",
        "methodtools",
        "mlflow",
        "mock",
        "moto",
        "newrelic",
        "nose",
        "numba",
        "numpy",
        "opentelemetry",
        "overrides",
        "parameterized",
        "prometheus_client",
        "pyinstrument",
        "ratelimit",
        "ray",
        "responses",
        "respx",
        "rest_framework",
        "retry",
        "retrying",
        "rich_click",
        "sentry_sdk",
        "six",
        "stamina",
        "statsd",
        "structlog",
        "tenacity",
        "tensorflow",
        "time_machine",
        "timeout_decorator",
        "torch",
        "typeguard",
        "vcr",
        "viztracer",
        "wandb",
        "weave",
        "wrapt",
    }
)

# Their routes and callbacks are live only when the application includes them.
_MODELLED_FRAMEWORKS = frozenset({"fastapi", "flask", "robot", "starlette"})


@dataclass
class _Scope:
    parsed: ParsedPythonFile
    file_key: str
    module: str
    names: dict[str, str]
    modules: dict[str, str]
    local_names: set[str]


@dataclass
class _ClassInfo:
    bases: list[str | None]
    members: set[str]


@dataclass
class _State:
    project_tops: set[str]
    forwarding: set[str] = field(default_factory=set)
    aliases: dict[str, str] = field(default_factory=dict)
    classes: dict[str, _ClassInfo] = field(default_factory=dict)
    # ``package.module.name`` -> where each value of a module variable is from
    objects: dict[str, list[str | None]] = field(default_factory=dict)

    def is_external(self, dotted: str | None) -> bool:
        if not dotted:
            return False
        top = dotted.split(".", 1)[0]
        if not top or top in self.project_tops:
            return False
        if top in sys.stdlib_module_names or top in _WRAPPER_LIBRARIES:
            return False
        return True

    def resolve(self, name: str | None, known) -> str | None:
        for _ in range(_MAX_ALIAS_HOPS):
            if name is None or name in known:
                return name
            name = self.aliases.get(name)
        return None


def _project_tops(module_names: dict[str, str], root: Path | None) -> set[str]:
    tops = set()
    for path, name in module_names.items():
        if name:
            tops.add(name.split(".", 1)[0])
        if root is None:
            continue
        try:
            parts = Path(path).resolve().relative_to(root).with_suffix("").parts
        except (OSError, ValueError):
            continue
        if not parts:
            continue
        tops.add(parts[0])
        if parts[0] in _SOURCE_ROOTS and len(parts) > 1:
            tops.add(parts[1])
    return tops


def _is_simple_value_expr(expr: ast.AST | None) -> bool:
    if expr is None or isinstance(expr, (ast.Constant, ast.Name, ast.Attribute)):
        return True
    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        return all(
            isinstance(item, (ast.Constant, ast.Name, ast.Attribute))
            for item in expr.elts
        )
    if isinstance(expr, ast.Dict):
        return all(
            (k is None or isinstance(k, (ast.Constant, ast.Name)))
            and isinstance(v, (ast.Constant, ast.Name, ast.Attribute))
            for k, v in zip(expr.keys, expr.values)
        )
    return False


def _module_local_names(tree: ast.Module) -> set[str]:
    names = set()
    for stmt in tree.body:
        if isinstance(stmt, (*_FUNCTION_NODES, ast.ClassDef)):
            names.add(stmt.name)
            continue
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            continue
        if (
            isinstance(stmt, ast.Assign)
            and all(isinstance(target, ast.Name) for target in stmt.targets)
            and _is_simple_value_expr(stmt.value)
        ):
            for target in stmt.targets:
                names.add(target.id)
            continue
        if (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and _is_simple_value_expr(stmt.value)
            and _is_simple_value_expr(stmt.annotation)
        ):
            names.add(stmt.target.id)
            continue
        for node in ast.walk(stmt):
            if isinstance(node, _FUNCTION_NODES):
                break
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                names.add(node.id)
    return names


def _attribute_chain(node: ast.AST) -> tuple[str | None, list[str]]:
    attrs = []
    current = node
    while isinstance(current, ast.Attribute):
        attrs.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        attrs.reverse()
        return current.id, attrs
    return None, []


def _import_origin(node: ast.AST, scope: _Scope) -> str | None:
    root, attrs = _attribute_chain(node)
    if root is None or root in scope.local_names:
        return None
    origin = scope.names.get(root) or scope.modules.get(root)
    if origin is None:
        return None
    return ".".join([origin, *attrs])


def _qualified_reference(node: ast.AST, scope: _Scope) -> str | None:
    root, attrs = _attribute_chain(node)
    if root is None:
        return None
    if root in scope.local_names:
        return ".".join([scope.module, root, *attrs])
    origin = scope.names.get(root) or scope.modules.get(root)
    if origin is None:
        return None
    return ".".join([origin, *attrs])


def _has_arguments(call: ast.Call) -> bool:
    return bool(call.args or call.keywords)


def _inherits_external_member(name: str, member: str, state: _State) -> bool:
    pending = [(name, 0)]
    seen = set()
    external = False
    while pending:
        current, depth = pending.pop()
        if current in seen or depth > _MAX_BASE_DEPTH:
            continue
        seen.add(current)
        info = state.classes.get(state.resolve(current, state.classes) or "")
        if info is None:
            if state.is_external(current):
                external = True
            continue
        if member in info.members:
            return False
        for base in info.bases:
            if base is None:
                return False
            pending.append((base, depth + 1))
    return external


def _is_external_factory(decorator: ast.AST, scope: _Scope, state: _State) -> bool:
    if not isinstance(decorator, ast.Call) or not _has_arguments(decorator):
        return False
    origin = _import_origin(decorator.func, scope)
    if state.is_external(origin):
        return True
    root, attrs = _attribute_chain(decorator.func)
    if root is None or len(attrs) != 1:
        return False
    owner = _qualified_reference(ast.Name(id=root, ctx=ast.Load()), scope)
    if owner is None or state.resolve(owner, state.classes) is None:
        return False
    return _inherits_external_member(owner, attrs[0], state)


def _library_receives(
    decorator: ast.AST, function: ast.AST, owners: DecoratorOwners, scope: _Scope, state: _State
) -> bool:
    """``@flow`` from a library, or ``@app.entrypoint`` on a library's object.

    Only an object whose every value comes from a library counts. The web
    frameworks that other modules follow from the application are left to them,
    and the project's own classes are judged by their bodies."""
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    root, attrs = _attribute_chain(target)
    if root is None or _is_wrapper(attrs[-1] if attrs else root, decorator):
        return False
    if origin := _import_origin(target, scope):
        if state.is_external(origin):
            return _is_unmodelled(origin) and not only_wraps(origin.rsplit(".", 1)[-1])
        sources, member = _shared_object(origin, attrs, state)
    elif attrs:
        sources, member = owners.sources(root, function), attrs[0]
    else:
        return False
    return _are_library_objects(sources, member, state)


def _is_wrapper(name: str, decorator: ast.AST) -> bool:
    if name == "timer":  # ``@timer()`` measures, ``@app.timer(5)`` schedules
        return not isinstance(decorator, ast.Call) or not _has_arguments(decorator)
    return only_wraps(name)


def _shared_object(
    origin: str, attrs: list[str], state: _State
) -> tuple[list[str | None], str]:
    """Where the variable of another project module is from, and the member
    that is used: ``app.entrypoint`` or ``module.app.entrypoint``."""
    path = origin
    for member in reversed(attrs):
        path = path.removesuffix(f".{member}")
        name = state.resolve(path, state.objects)
        if name is not None:
            return state.objects[name], member
    return [], ""


def _value_origin(node: ast.AST, scope: _Scope, state: _State) -> str | None:
    """The import or the project class behind a value, not another variable."""
    if origin := _import_origin(node, scope):
        return origin
    own = _qualified_reference(node, scope)
    return own if state.resolve(own, state.classes) is not None else None


def _are_library_objects(sources: list[str | None], member: str, state: _State) -> bool:
    return bool(sources) and all(
        _is_library_object(source, member, state) for source in sources
    )


def _is_library_object(source: str | None, member: str, state: _State) -> bool:
    if source is None:
        return False
    if state.resolve(source, state.classes) is not None:
        return _inherits_external_member(source, member, state)
    return state.is_external(source) and _is_unmodelled(source)


def _is_unmodelled(origin: str) -> bool:
    return origin.split(".", 1)[0] not in _MODELLED_FRAMEWORKS


def _dotted_text(node: ast.AST) -> str | None:
    root, attrs = _attribute_chain(node)
    if root is None:
        return None
    return ".".join([root, *attrs])


def _is_registration_expression(
    expression: ast.AST, scope: _Scope, state: _State, *, applied_bare: bool
) -> bool:
    target = expression
    if isinstance(expression, ast.Call):
        target = expression.func
    dotted = _dotted_text(target)
    if dotted is None:
        return False
    qualified = _qualified_reference(target, scope)
    if state.resolve(qualified, state.forwarding) is not None:
        return True
    if _is_external_factory(expression, scope, state):
        return True
    origin = _import_origin(target, scope)
    if isinstance(target, ast.Name):
        if origin is None or not state.is_external(origin):
            return False
        return is_registration_decorator(target.id, origin)
    if applied_bare and target.attr in ROUTE_METHODS:
        return False
    return is_registration_decorator(dotted, origin)


def _mentions(node: ast.AST, names: set[str]) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in names:
            return True
    return False


def _carrier_names_and_decorators(
    node: ast.FunctionDef | ast.AsyncFunctionDef, param: str
) -> tuple[set[str], list[tuple[ast.AST, bool]]]:
    carriers = {param}
    candidates: list[tuple[ast.AST, bool]] = []
    for stmt in _iter_own_statements(node.body):
        if isinstance(stmt, _FUNCTION_NODES) and _mentions(stmt, {param}):
            carriers.add(stmt.name)
            candidates.extend((decorator, False) for decorator in stmt.decorator_list)
    return carriers, candidates


def _registration_candidates(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[tuple[ast.AST, bool]]:
    """Collect expressions that could register ``node``'s first parameter."""
    param = _first_param(node)
    if param is None:
        return []
    carriers, candidates = _carrier_names_and_decorators(node, param)
    for child in _own_body_nodes(node):
        if not isinstance(child, ast.Call) or not child.args:
            continue
        first = child.args[0]
        if isinstance(first, ast.Name) and first.id in carriers:
            candidates.append((child.func, not isinstance(child.func, ast.Call)))
    return candidates


def _forwarding_candidates(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[tuple[ast.AST, bool]]:
    candidates = _registration_candidates(node)
    returned = _returned_local_function_names(node)
    if returned:
        for stmt in _iter_own_statements(node.body):
            if isinstance(stmt, _FUNCTION_NODES) and stmt.name in returned:
                candidates.extend(_registration_candidates(stmt))
    return candidates


def _collect_classes(scope: _Scope, state: _State) -> None:
    for stmt in scope.parsed.tree.body:
        if not isinstance(stmt, ast.ClassDef):
            continue
        bases = []
        for base in stmt.bases:
            expression = base
            if isinstance(expression, ast.Subscript):
                expression = expression.value
            bases.append(_qualified_reference(expression, scope))
        members = set()
        for child in stmt.body:
            if isinstance(child, (*_FUNCTION_NODES, ast.ClassDef)):
                members.add(child.name)
            elif isinstance(child, ast.Assign):
                for target in child.targets:
                    if isinstance(target, ast.Name):
                        members.add(target.id)
            elif isinstance(child, ast.AnnAssign) and isinstance(
                child.target, ast.Name
            ):
                members.add(child.target.id)
        state.classes[f"{scope.module}.{stmt.name}"] = _ClassInfo(bases, members)


def find_external_decorator_targets(
    definitions: dict[str, Any],
    parsed_files: Sequence[ParsedPythonFile],
    module_names: dict[str, str] | None,
    root: Path | None = None,
) -> list[Any]:
    if not module_names:
        return []
    resolved_files: dict[str, str] = {}
    modules_by_file = {}
    for path, name in module_names.items():
        modules_by_file[_resolved(path, resolved_files)] = name
    state = _State(project_tops=_project_tops(module_names, root))

    scopes = []
    for parsed in parsed_files:
        file_key = _resolved(parsed.path, resolved_files)
        module = modules_by_file.get(file_key, "")
        if not module:
            continue
        names, modules = _import_aliases(parsed.tree, module, parsed.path)
        scope = _Scope(
            parsed, file_key, module, names, modules, _module_local_names(parsed.tree)
        )
        scopes.append(scope)
        for local, target in names.items():
            state.aliases[f"{module}.{local}"] = target
        _collect_classes(scope, state)

    owners_by_file = {}
    for scope in scopes:
        owners = DecoratorOwners(
            scope.parsed.tree, lambda node, scope=scope: _value_origin(node, scope, state)
        )
        owners_by_file[scope.file_key] = owners
        for name in owners.module_bound_names():
            if name in scope.local_names and (
                sources := owners.sources(name, scope.parsed.tree)
            ):
                state.objects[f"{scope.module}.{name}"] = sources

    for scope in scopes:
        for stmt in scope.parsed.tree.body:
            if isinstance(stmt, _FUNCTION_NODES) and _is_registration_decorator(stmt):
                state.forwarding.add(f"{scope.module}.{stmt.name}")
    seeded = set(state.forwarding)
    candidate_functions: list[tuple[str, _Scope, list[tuple[ast.AST, bool]]]] = []
    for scope in scopes:
        for stmt in scope.parsed.tree.body:
            if not isinstance(stmt, _FUNCTION_NODES):
                continue
            qualified = f"{scope.module}.{stmt.name}"
            if qualified in state.forwarding:
                continue
            candidates = _forwarding_candidates(stmt)
            if candidates:
                candidate_functions.append((qualified, scope, candidates))

    for _ in range(_MAX_FORWARDING_ROUNDS):
        added = False
        remaining_candidates = []
        for qualified, scope, candidates in candidate_functions:
            if any(
                _is_registration_expression(expr, scope, state, applied_bare=bare)
                for expr, bare in candidates
            ):
                state.forwarding.add(qualified)
                added = True
            else:
                remaining_candidates.append((qualified, scope, candidates))
        candidate_functions = remaining_candidates
        if not added:
            break
    forwarding = state.forwarding - seeded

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
    for scope in scopes:
        owners = owners_by_file[scope.file_key]
        source = parsed_source(scope.parsed)
        if source is not None and "@" not in source:
            continue
        for node in _iter_all_statements(scope.parsed.tree):
            if not isinstance(node, _FUNCTION_NODES) or not node.decorator_list:
                continue
            for decorator in node.decorator_list:
                registered = _is_external_factory(
                    decorator, scope, state
                ) or _library_receives(decorator, node, owners, scope, state)
                if not registered and forwarding:
                    _leaf, qualified = _decorator_reference(
                        decorator, scope.names, scope.modules, scope.module
                    )
                    registered = state.resolve(qualified, forwarding) is not None
                if not registered:
                    continue
                defn = defs_by_line.get((scope.file_key, node.lineno))
                if defn is not None and id(defn) not in seen:
                    seen.add(id(defn))
                    targets.append(defn)
                break
    return targets
