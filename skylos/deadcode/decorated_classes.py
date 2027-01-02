"""Classes a decorator may keep, and classes a project config file names.

A decorator receives the class object, so one that stores it somewhere makes it
reachable without the class ever being mentioned again. A decorated class stays
dead only when every decorator is known to hand the class back and no more.
"""

from __future__ import annotations

import ast
import re
import sys
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from skylos.constants import DEFAULT_EXCLUDE_FOLDERS
from skylos.core.file_discovery import discover_source_files
from skylos.core.safe_cache_io import read_text_no_symlink
from skylos.deadcode._registration_common import (
    _FUNCTION_NODES,
    _import_aliases,
    _iter_all_statements,
    _own_body_nodes,
    _resolved,
)
from skylos.deadcode._registration_external import (
    _WRAPPER_LIBRARIES,
    _attribute_chain,
    _module_local_names,
    _project_tops,
    _qualified_reference,
    _Scope,
    _State,
)
from skylos.deadcode.python_ast import ParsedPythonFile, parsed_source

_MAX_DEPTH = 6
_CLASS_SHAPING_LIBRARIES = _WRAPPER_LIBRARIES | frozenset(
    {
        "attr",
        "attrs",
        "dataclasses_json",
        "marshmallow_dataclass",
        "pydantic",
        "typing_extensions",
        "zope",
    }
)
_READING_BUILTINS = frozenset(
    {
        "callable",
        "delattr",
        "dir",
        "getattr",
        "hasattr",
        "hash",
        "id",
        "isinstance",
        "issubclass",
        "print",
        "repr",
        "setattr",
        "str",
        "super",
        "type",
        "vars",
    }
)
_CONFIG_SUFFIXES = (".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf")
_MAX_CONFIG_FILES = 20_000
_MAX_CONFIG_BYTES = 512 * 1024
_CONFIG_COMMENT_RE = re.compile(r"(?:^|\s)[#;].*")
_DOTTED_PATH_RE = re.compile(
    r"(?<![\w./\\-])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)(?::([A-Za-z_]\w*))?(?![\w./\\(-])"
)


@dataclass(frozen=True)
class _Function:
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
    scope: _Scope
    is_method: bool = False

    def parameters(self) -> list[str]:
        args = self.node.args
        names = [arg.arg for arg in (*args.posonlyargs, *args.args)]
        static = any(
            isinstance(decorator, ast.Name) and decorator.id == "staticmethod"
            for decorator in getattr(self.node, "decorator_list", ())
        )
        return names[1:] if self.is_method and not static else names

    def body(self) -> Iterator[ast.AST]:
        if isinstance(self.node, ast.Lambda):
            yield from ast.walk(self.node.body)
        else:
            yield from _own_body_nodes(self.node)

    def returned(self) -> Iterator[ast.AST]:
        if isinstance(self.node, ast.Lambda):
            yield self.node.body
            return
        for node in self.body():
            if isinstance(node, ast.Return) and node.value is not None:
                yield node.value


class _Decorators:
    def __init__(self, scopes: Sequence[_Scope], state: _State) -> None:
        self.state = state
        self.functions: dict[str, _Function] = {}
        self.methods: dict[str, list[_Function]] = defaultdict(list)
        for scope in scopes:
            for node in scope.parsed.tree.body:
                if isinstance(node, _FUNCTION_NODES):
                    self.functions[f"{scope.module}.{node.name}"] = _Function(
                        node, scope
                    )
                elif isinstance(node, ast.ClassDef):
                    self._add_methods(node, scope)

    def _add_methods(self, owner: ast.ClassDef, scope: _Scope) -> None:
        for node in owner.body:
            if isinstance(node, _FUNCTION_NODES):
                self.methods[node.name].append(_Function(node, scope, True))

    def may_keep(self, expression: ast.AST, scope: _Scope, depth: int = 0) -> bool:
        """Whether applying this decorator can store the class it is given."""
        target = expression
        while isinstance(target, ast.Call):
            target = target.func
        root, attrs = _attribute_chain(target)
        qualified = _qualified_reference(target, scope)
        if depth > _MAX_DEPTH or root is None:
            return True
        if qualified is None:
            return attrs != [] or root not in _READING_BUILTINS
        if self._only_shapes(qualified):
            return False
        if isinstance(expression, ast.Call):
            keeps = self._factory_keeps
        else:
            keeps = self._keeps
        return any(
            keeps(function, depth) for function in self._named(target, qualified)
        )

    def _only_shapes(self, qualified: str) -> bool:
        top = qualified.split(".", 1)[0]
        if top in self.state.project_tops:
            return False
        return top in sys.stdlib_module_names or top in _CLASS_SHAPING_LIBRARIES

    def _named(self, target: ast.AST, qualified: str) -> list[_Function | None]:
        """The project functions a reference can mean; ``None`` for unseen code."""
        resolved = self.state.resolve(qualified, self.functions)
        if resolved is not None:
            return [self.functions[resolved]]
        if isinstance(target, ast.Attribute):
            return list(self.methods.get(target.attr, ())) or [None]
        return [None]

    def _keeps(self, function: _Function | None, depth: int) -> bool:
        if function is None:
            return True
        parameters = function.parameters()
        return not parameters or self._stores(function, {parameters[0]}, depth)

    def _factory_keeps(self, function: _Function | None, depth: int) -> bool:
        # A factory can delegate to a method of the same name on its argument.
        if function is None or depth > _MAX_DEPTH:
            return True
        unknown = True
        for keeps in self._applied_later(function, depth):
            if keeps:
                return True
            unknown = False
        return unknown

    def _applied_later(self, function: _Function, depth: int) -> Iterator[bool]:
        """One answer for each thing a decorator factory can return."""
        nested = {
            node.name: node
            for node in function.body()
            if isinstance(node, _FUNCTION_NODES)
        }
        for value in function.returned():
            if isinstance(value, ast.Lambda):
                inner = _Function(value, function.scope)
            elif isinstance(value, ast.Name) and value.id in nested:
                inner = _Function(nested[value.id], function.scope)
            elif isinstance(value, ast.Call):
                yield self._returned_call_keeps(value, function, depth)
                continue
            else:
                continue
            yield self._keeps(inner, depth + 1)

    def _returned_call_keeps(
        self, call: ast.Call, function: _Function, depth: int
    ) -> bool:
        root, attrs = _attribute_chain(call.func)
        own_names = set(function.parameters())
        if root in own_names and attrs:
            methods = self.methods.get(attrs[-1])
            if not methods:
                return True
            return any(self._factory_keeps(method, depth + 1) for method in methods)
        if (attrs or [root])[-1] == "partial" and call.args:
            return self.may_keep(call.args[0], function.scope, depth + 1)
        return self.may_keep(call, function.scope, depth + 1)

    def _stores(self, function: _Function, aliases: set[str], depth: int) -> bool:
        direct = set() if isinstance(function.node, ast.Lambda) else set(function.node.body)
        outer = set()
        for node in function.body():
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                outer.update(node.names)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                if _stores_assignment(node, aliases, outer, direct=node in direct):
                    return True
            elif (
                isinstance(node, ast.Call)
                and _receives(node, aliases)
                and self._call_stores(node, aliases, function.scope, depth)
            ):
                return True
        return False

    def _call_stores(
        self, call: ast.Call, aliases: set[str], scope: _Scope, depth: int
    ) -> bool:
        root, attrs = _attribute_chain(call.func)
        if root is None:
            return self.may_keep(call.func, scope, depth + 1)
        if not attrs and root == "setattr" and len(call.args) == 3:
            owner, _, value = call.args
            return not _is_alias(owner, aliases) and _mentions_value(value, aliases)
        if not attrs and root in _READING_BUILTINS:
            return False
        qualified = _qualified_reference(call.func, scope)
        if qualified is None or depth > _MAX_DEPTH:
            return True
        if self._only_shapes(qualified):
            return False
        return any(
            self._stores_argument(function, call, aliases, depth)
            for function in self._named(call.func, qualified)
        )

    def _stores_argument(
        self, function: _Function | None, call: ast.Call, aliases: set[str], depth: int
    ) -> bool:
        if function is None:
            return True
        passed = {
            parameter
            for argument, parameter in zip(call.args, function.parameters())
            if _is_alias(argument, aliases)
        }
        return not passed or self._stores(function, passed, depth + 1)


def _is_alias(node: ast.AST, aliases: set[str]) -> bool:
    return isinstance(node, ast.Name) and node.id in aliases


def _mentions_value(node: ast.AST | None, aliases: set[str]) -> bool:
    """Whether the object itself is used, not just something read from it."""
    if node is None:
        return False
    if isinstance(node, ast.Name):
        return node.id in aliases
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return False
    return any(_mentions_value(child, aliases) for child in ast.iter_child_nodes(node))


def _receives(call: ast.Call, aliases: set[str]) -> bool:
    return any(_mentions_value(argument, aliases) for argument in call.args) or any(
        _mentions_value(keyword.value, aliases) for keyword in call.keywords
    )


def _stores_assignment(
    node: ast.Assign | ast.AnnAssign, aliases: set[str], outer: set[str], *, direct: bool
) -> bool:
    if node.value is None:
        return False
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    local = {target.id for target in targets if isinstance(target, ast.Name)}
    if not _mentions_value(node.value, aliases):
        # A conditional reassignment can leave the original class in place.
        if direct:
            aliases.difference_update(local)
        return False
    if _is_alias(node.value, aliases):
        aliases.update(local)
    return bool(local & outer) or any(
        isinstance(target, (ast.Subscript, ast.Attribute))
        and _attribute_chain(target)[0] not in aliases
        for target in targets
    )


def find_kept_classes(
    definitions: dict[str, Any],
    parsed_files: Sequence[ParsedPythonFile],
    module_names: dict[str, str] | None,
    root: Path | None = None,
) -> list[Any]:
    if not module_names:
        return []
    resolved: dict[str, str] = {}
    classes = _classes_by_line(definitions, resolved)
    if not classes:
        return []
    scopes, state = _scopes(parsed_files, module_names, root, resolved)
    decorated_classes: list[tuple[_Scope, ast.ClassDef, Any]] = []
    for scope in scopes:
        source = parsed_source(scope.parsed)
        if source is not None and ("@" not in source or "class " not in source):
            continue
        for node in _iter_all_statements(scope.parsed.tree):
            if not isinstance(node, ast.ClassDef) or not node.decorator_list:
                continue
            definition = classes.get((scope.file_key, node.lineno))
            if definition is not None:
                decorated_classes.append((scope, node, definition))
    if not decorated_classes:
        return []
    decorators = _Decorators(scopes, state)
    return [
        definition
        for scope, node, definition in decorated_classes
        if any(
            decorators.may_keep(decorator, scope) for decorator in node.decorator_list
        )
    ]


def _classes_by_line(
    definitions: dict[str, Any], resolved: dict[str, str]
) -> dict[tuple[str, int], Any]:
    found = {}
    for definition in definitions.values():
        if getattr(definition, "type", None) == "class":
            filename = getattr(definition, "filename", "")
            line = int(getattr(definition, "line", 0) or 0)
            found[_resolved(filename, resolved), line] = definition
    return found


def _scopes(
    parsed_files: Sequence[ParsedPythonFile],
    module_names: dict[str, str],
    root: Path | None,
    resolved: dict[str, str],
) -> tuple[list[_Scope], _State]:
    modules_by_file = {
        _resolved(path, resolved): name for path, name in module_names.items()
    }
    state = _State(project_tops=_project_tops(module_names, root))
    scopes = []
    for parsed in parsed_files:
        file_key = _resolved(parsed.path, resolved)
        module = modules_by_file.get(file_key)
        if not module:
            continue
        names, modules = _import_aliases(parsed.tree, module, parsed.path)
        local = _module_local_names(parsed.tree)
        scopes.append(_Scope(parsed, file_key, module, names, modules, local))
        for name, target in names.items():
            state.aliases[f"{module}.{name}"] = target
    return scopes, state


def find_config_named_targets(
    definitions: dict[str, Any],
    module_names: dict[str, str] | None,
    root: Path,
    *,
    exclude_folders: Iterable[str] | None = None,
) -> list[Any]:
    """Top-level classes and functions whose full dotted path a config gives."""
    if not module_names:
        return []
    modules = {name for name in module_names.values() if name}
    packages: dict[str, set[str]] = defaultdict(set)
    tops = {name.split(".", 1)[0] for name in modules}
    for path in _config_paths(root, tops, exclude_folders):
        package, _, name = path.rpartition(".")
        packages[name].add(package)
    return [
        definition
        for definition in definitions.values()
        if getattr(definition, "type", None) in {"class", "function"}
        and _is_named(getattr(definition, "name", ""), modules, packages)
    ]


def _is_named(
    full_name: str, modules: set[str], packages: dict[str, set[str]]
) -> bool:
    """A package may re-export the name, so any parent of its module counts."""
    module, _, name = full_name.rpartition(".")
    return module in modules and any(
        module == package or module.startswith(f"{package}.")
        for package in packages.get(name, ())
    )


def _config_paths(
    root: Path, tops: set[str], exclude_folders: Iterable[str] | None
) -> set[str]:
    excluded = set(DEFAULT_EXCLUDE_FOLDERS).union(exclude_folders or ())
    files = discover_source_files(
        root, _CONFIG_SUFFIXES, exclude_folders=sorted(excluded)
    )
    paths = set()
    for path in files[:_MAX_CONFIG_FILES]:
        text = read_text_no_symlink(
            path, max_bytes=_MAX_CONFIG_BYTES, encoding="utf-8", errors="ignore"
        )
        for dotted in _dotted_paths(text or ""):
            if dotted.split(".", 1)[0] in tops:
                paths.add(dotted)
    return paths


def _dotted_paths(text: str) -> Iterator[str]:
    for line in text.splitlines():
        for match in _DOTTED_PATH_RE.finditer(_CONFIG_COMMENT_RE.sub("", line)):
            yield ".".join(part for part in match.groups() if part)
