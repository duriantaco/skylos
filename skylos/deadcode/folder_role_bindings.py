"""Python bindings that a test, example or benchmark folder cannot make live.

A folder role says who may call or read a file's top-level definitions: a
test runner, a person running an example, a benchmark harness. It says
nothing about an import or a function local that nothing reads, so those
are judged like library code. The exceptions are the imported names pytest
and unittest read from a test module's namespace without a visible read.
"""

from __future__ import annotations

import ast
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, NamedTuple

from skylos.core.safe_cache_io import read_project_text_no_symlink, strip_utf8_bom
from skylos.deadcode._reachability_bindings import bound_names

_FUNCTION_TYPES = frozenset({"function", "method"})
_FIXTURE_NAME_CALLS = frozenset({"usefixtures", "getfixturevalue", "lazy_fixture"})
_MAX_BASE_DEPTH = 16
_MAX_FIXTURE_SOURCE_BYTES = 1_000_000
PYTEST_FIXTURE_PROVIDER_UNRESOLVED = "pytest_fixture_provider_unresolved"


class _TestNamespace(NamedTuple):
    requests: frozenset[str]
    imports: dict[tuple[int, str], tuple[ast.ImportFrom, str]]


class PytestImportLookup:
    def __init__(self, project_root: Path | str):
        self.root = Path(project_root).resolve()
        self.namespaces: dict[Path, _TestNamespace] = {}
        self.providers: dict[Path, dict[str, bool | None] | None] = {}

    def _tree(self, path: Path) -> ast.Module | None:
        source = read_project_text_no_symlink(
            self.root, path, max_bytes=_MAX_FIXTURE_SOURCE_BYTES
        )
        if source is None:
            return None
        try:
            return ast.parse(strip_utf8_bom(source), filename=str(path))
        except (SyntaxError, ValueError, RecursionError):
            return None

    def namespace(self, path: Path) -> _TestNamespace:
        if path not in self.namespaces:
            tree = self._tree(path)
            self.namespaces[path] = _test_namespace(path, tree)
        return self.namespaces[path]

    def provider_fixture(
        self, path: Path, node: ast.ImportFrom, name: str
    ) -> bool | None:
        statuses = {
            bindings.get(name)
            for path in self._provider_paths(path, node)
            if (bindings := self._provider_bindings(path)) is not None
        }
        if len(statuses) == 1:
            return statuses.pop()
        if (
            not statuses
            and node.level == 0
            and node.module
            and node.module.split(".", 1)[0] in sys.stdlib_module_names
        ):
            return False
        return None

    def _provider_bindings(self, path: Path) -> dict[str, bool | None] | None:
        if path not in self.providers:
            tree = self._tree(path)
            self.providers[path] = None if tree is None else _provider_bindings(tree)
        return self.providers[path]

    def _provider_paths(self, path: Path, node: ast.ImportFrom):
        parts = node.module.split(".") if node.module else ()
        if node.level:
            bases = path.parents[node.level - 1 : node.level]
        else:
            bases = (
                self.root,
                self.root / "src",
                self.root / "lib",
                self.root / "python",
                path.parent,
            )
        for base in dict.fromkeys(bases):
            module_path = base.joinpath(*parts)
            if parts:
                yield module_path.with_suffix(".py")
            yield module_path / "__init__.py"


def function_local_owner(definition: Any, definitions: Mapping[str, Any]) -> Any:
    """The function or method whose body binds ``definition``, if any."""
    name = str(getattr(definition, "name", ""))
    if "." not in name:
        return None
    owner = definitions.get(name.rsplit(".", 1)[0])
    if owner is not None and getattr(owner, "type", None) in _FUNCTION_TYPES:
        return owner
    return None


def is_scope_binding(definition: Any, definitions: Mapping[str, Any]) -> bool:
    """True for a Python import or function local, whatever folder it is in."""
    if not str(getattr(definition, "filename", "")).endswith(".py"):
        return False
    kind = getattr(definition, "type", None)
    if kind == "import":
        return True
    return (
        kind == "variable" and function_local_owner(definition, definitions) is not None
    )


def pytest_namespace_import_reason(
    definition: Any,
    definitions: Mapping[str, Any],
    lookup: PytestImportLookup,
) -> str | None:
    """Evidence that pytest or unittest reads an import from a test module."""
    if getattr(definition, "type", None) != "import":
        return None
    path = Path(str(definition.filename))
    target = str(definition.name)
    binding = str(getattr(definition, "binding_name", "") or definition.simple_name)
    resolved = definitions.get(target)
    reason = _collected_name_reason(path, binding) or (
        _imported_definition_reason(resolved, definitions)
    )
    if reason is not None:
        return reason
    namespace = lookup.namespace(path)
    if binding in namespace.requests:
        return "pytest fixture requested by name in this module"
    imported = namespace.imports.get((definition.line, binding))
    return _direct_fixture_reason(lookup, path, imported) if imported else None


def _direct_fixture_reason(
    lookup: PytestImportLookup, path: Path, imported: tuple[ast.ImportFrom, str]
) -> str | None:
    provider = lookup.provider_fixture(path, *imported)
    if provider is True:
        return "pytest fixture imported into a test module"
    if provider is False:
        return None
    return PYTEST_FIXTURE_PROVIDER_UNRESOLVED


def _collected_name_reason(path: Path, binding: str) -> str | None:
    if path.name == "conftest.py" and binding.startswith("pytest_"):
        return "pytest hook imported into conftest.py"
    if binding.startswith(("test", "Test")):
        return "pytest collects test names from the test module"
    return None


def _imported_definition_reason(
    resolved: Any, definitions: Mapping[str, Any]
) -> str | None:
    if resolved is None:
        return None
    if _is_fixture(resolved):
        return "pytest fixture imported into a test module"
    if _is_test_case_class(resolved, definitions):
        return "unittest collects TestCase classes from the test module"
    return None


def _is_fixture(definition: Any) -> bool:
    if getattr(definition, "type", None) not in _FUNCTION_TYPES:
        return False
    return any(
        str(decorator).rsplit(".", 1)[-1] == "fixture"
        for decorator in getattr(definition, "decorators", None) or ()
    )


def _is_test_case_class(definition: Any, definitions: Mapping[str, Any]) -> bool:
    if getattr(definition, "type", None) != "class":
        return False
    pending = [definition]
    seen: set[str] = set()
    while pending and len(seen) < _MAX_BASE_DEPTH:
        for base_name in _new_base_names(pending.pop(), seen):
            if base_name.rsplit(".", 1)[-1].endswith("TestCase"):
                return True
            parent = definitions.get(base_name)
            if getattr(parent, "type", None) == "class":
                pending.append(parent)
    return False


def _new_base_names(definition: Any, seen: set[str]) -> list[str]:
    names = [
        str(base)
        for base in getattr(definition, "base_classes", None) or ()
        if str(base) not in seen
    ]
    seen.update(names)
    return names


def _test_namespace(path: Path, tree: ast.Module | None) -> _TestNamespace:
    if tree is None:
        return _TestNamespace(frozenset(), {})
    requests = _requested_names(tree)
    if not _possible_pytest_namespace(path, tree):
        return _TestNamespace(requests, {})
    imports = {
        (alias.lineno, alias.asname or alias.name): (node, alias.name)
        for node in tree.body
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if alias.name != "*"
    }
    return _TestNamespace(requests, imports)


def _possible_pytest_namespace(path: Path, tree: ast.Module) -> bool:
    if path.name == "conftest.py" or path.stem.startswith("test_"):
        return True
    if path.stem.endswith("_test"):
        return True
    return any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and node.name.startswith(("test", "Test"))
        for node in tree.body
    )


def _provider_bindings(tree: ast.Module) -> dict[str, bool | None]:
    module_aliases: set[str] = set()
    fixture_aliases: set[str] = set()
    bindings: dict[str, bool | None] = {}
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            _note_provider_imports(node, module_aliases, fixture_aliases, bindings)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bindings[node.name] = _fixture_definition(
                node, module_aliases, fixture_aliases
            )
            module_aliases.discard(node.name)
            fixture_aliases.discard(node.name)
        else:
            names = bound_names((node,)).counts
            fixture = _assigned_fixture(node, module_aliases, fixture_aliases)
            module_aliases.difference_update(names)
            fixture_aliases.difference_update(names)
            bindings.update(dict.fromkeys(names, fixture))
    return bindings


def _assigned_fixture(node, module_aliases, fixture_aliases) -> bool | None:
    if not isinstance(node, (ast.Assign, ast.AnnAssign)):
        return None
    if isinstance(node.value, ast.Constant):
        return False
    if isinstance(node.value, ast.Call) and _is_pytest_fixture_decorator(
        node.value.func, module_aliases, fixture_aliases
    ):
        return True
    return None


def _note_provider_imports(node, module_aliases, fixture_aliases, bindings) -> None:
    for alias in node.names:
        name = alias.asname or alias.name.split(".", 1)[0]
        module_aliases.discard(name)
        fixture_aliases.discard(name)
        bindings[name] = None
        if isinstance(node, ast.Import):
            if alias.name == "pytest":
                module_aliases.add(name)
        elif node.level == 0 and node.module == "pytest" and alias.name == "fixture":
            fixture_aliases.add(name)


def _fixture_definition(node, module_aliases, fixture_aliases) -> bool | None:
    if not node.decorator_list:
        return False
    if _is_pytest_fixture_decorator(
        node.decorator_list[0], module_aliases, fixture_aliases
    ):
        return True
    return None


def _is_pytest_fixture_decorator(decorator, module_aliases, fixture_aliases) -> bool:
    if isinstance(decorator, ast.Call):
        decorator = decorator.func
    if isinstance(decorator, ast.Name):
        return decorator.id in fixture_aliases
    return (
        isinstance(decorator, ast.Attribute)
        and decorator.attr == "fixture"
        and isinstance(decorator.value, ast.Name)
        and decorator.value.id in module_aliases
    )


def _requested_names(tree: ast.Module) -> frozenset[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            names.update(_parameter_names(node.args))
        elif isinstance(node, ast.Call) and (
            _callee_name(node.func) in _FIXTURE_NAME_CALLS
        ):
            names.update(_string_arguments(node))
    return frozenset(names)


def _parameter_names(arguments: ast.arguments) -> set[str]:
    return {
        arg.arg
        for arg in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)
    }


def _string_arguments(call: ast.Call) -> set[str]:
    return {
        argument.value
        for argument in call.args
        if isinstance(argument, ast.Constant) and isinstance(argument.value, str)
    }


def _callee_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None
