"""Python bindings that a test, example or benchmark folder cannot make live.

A folder role says who may call or read a file's top-level definitions: a
test runner, a person running an example, a benchmark harness. It says
nothing about an import or a function local that nothing reads, so those
are judged like library code. The exceptions are the imported names pytest
and unittest read from a test module's namespace without a visible read.
"""

from __future__ import annotations

import ast
import builtins
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, NamedTuple

from skylos.constants import get_non_library_dir_kind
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


class _Provider(NamedTuple):
    fixtures: dict[str, bool | None]
    forwarded: dict[str, tuple[ast.ImportFrom, str]]
    plain_bases: frozenset[str]


class PytestImportLookup:
    def __init__(self, project_root: Path | str):
        self.root = Path(project_root).resolve()
        self.namespaces: dict[Path, _TestNamespace] = {}
        self.providers: dict[Path, _Provider | None] = {}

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
        # Follow only uniquely resolved imports, including aliases in package
        # initializers. A cycle or competing module is not a negative proof.
        seen = set()
        while len(seen) < _MAX_BASE_DEPTH:
            paths = [p for p in self._provider_paths(path, node) if p.is_file()]
            if (
                not paths
                and not node.level
                and node.module
                and node.module.partition(".")[0] in sys.stdlib_module_names
            ):
                return False
            if len(paths) != 1 or (paths[0], name) in seen:
                return None
            path = paths[0]
            seen.add((path, name))
            provider = self._provider(path)
            if provider is None:
                return None
            if name not in provider.forwarded:
                return provider.fixtures.get(name)
            node, name = provider.forwarded[name]
        return None

    def _provider(self, path: Path, depth: int = 0) -> _Provider | None:
        if depth >= _MAX_BASE_DEPTH:
            return None
        if path not in self.providers:
            # A cycle cannot establish a class's ancestry.
            self.providers[path] = None
            tree = self._tree(path)
            if tree is not None:
                self.providers[path] = _provider(tree, path, self, depth)
        return self.providers[path]

    def plain_base(self, path, node, name, depth) -> bool:
        choices = [
            p for p in self._provider_paths(path, node) if p.exists() or p.is_symlink()
        ]
        if not choices:
            return not node.level and node.module == "abc" and name == "ABC"
        if len(choices) != 1:
            return False
        provider = self._provider(choices[0], depth + 1)
        return provider is not None and name in provider.plain_bases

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


def imported_example_modules(definitions, module_by_file, root) -> dict[str, str]:
    """A file used as a module by another example is not a standalone script."""
    imported = {}
    for binding in definitions.values():
        if binding.type != "import" or not str(binding.filename).endswith(".py"):
            continue
        target = definitions.get(binding.name)
        if target is None or target.type not in {"class", "function"}:
            continue
        source = str(target.filename)
        if (
            source != str(binding.filename)
            and module_by_file.get(source) == binding.name.rpartition(".")[0]
            and get_non_library_dir_kind(source, root) == "example"
            and get_non_library_dir_kind(binding.filename, root) == "example"
        ):
            imported[source] = module_by_file[source]
    return imported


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


def _dataclass_decorators(tree, path, lookup, counts):
    """A locally defined decorator can return a fixture in place of a class."""
    result = {}
    for stmt in tree.body:
        if (
            not isinstance(stmt, ast.ImportFrom)
            or stmt.level
            or stmt.module != "dataclasses"
        ):
            continue
        if any(
            p.exists() or p.is_symlink() for p in lookup._provider_paths(path, stmt)
        ):
            return {}
        for alias in stmt.names:
            local = alias.asname or alias.name
            if alias.name == "dataclass" and counts[local] == 1:
                result[local] = stmt.lineno
    return result


def _plain_dataclass(cls, decorators):
    if len(cls.decorator_list) != 1 or cls.bases or cls.keywords:
        return False
    decorator = cls.decorator_list[0]
    return (
        isinstance(decorator, ast.Name)
        and decorators.get(decorator.id, cls.lineno) < cls.lineno
        and "__test__" not in bound_names(cls.body).counts
    )


def _provider(
    tree: ast.Module, path: Path, lookup: PytestImportLookup, depth: int
) -> _Provider | None:
    counts = bound_names(tree.body).counts
    if (
        "*" in counts
        or "__getattr__" in counts
        or any(
            isinstance(n, ast.Name) and n.id in {"globals", "exec", "eval"}
            for n in ast.walk(tree)
        )
    ):
        return None
    forwarded = {
        alias.asname or alias.name: (stmt, alias.name)
        for stmt in tree.body
        if isinstance(stmt, ast.ImportFrom)
        for alias in stmt.names
        if counts[alias.asname or alias.name] == 1
    }
    fixtures = _provider_bindings(tree)
    dataclasses = _dataclass_decorators(tree, path, lookup, counts)
    # Accept only known bases. A TestCase subclass can be discovered even
    # when its imported name does not begin with Test.
    plain = {
        name
        for name, obj in vars(builtins).items()
        if isinstance(obj, type) and not counts[name]
    }
    local_bases = set()

    def plain_base(base, line):
        if not isinstance(base, ast.Name):
            return False
        if base.id in plain:
            return True
        if base.id not in forwarded:
            return False
        node, name = forwarded[base.id]
        return node.lineno < line and lookup.plain_base(path, node, name, depth)

    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef):
            continue
        if _plain_dataclass(cls, dataclasses):
            fixtures[cls.name] = False
        elif (
            cls.keywords
            or cls.decorator_list
            or "__test__" in bound_names(cls.body).counts
            or not all(plain_base(base, cls.lineno) for base in cls.bases)
        ):
            if fixtures[cls.name] is False:
                fixtures[cls.name] = None
        elif (
            counts[cls.name] == 1
            and "__init_subclass__" not in bound_names(cls.body).counts
        ):
            plain.add(cls.name)
            local_bases.add(cls.name)
    for name, count in counts.items():
        if count != 1:
            fixtures[name] = None
    # Loading a submodule binds it on the package even when only a
    # member was imported. An explicit package binding takes precedence.
    if path.name == "__init__.py":
        for node in tree.body:
            if not isinstance(node, ast.ImportFrom) or not node.module:
                continue
            parent, _, child = node.module.rpartition(".")
            local = (node.level == 1 and not parent) or (
                not node.level and parent == path.parent.name
            )
            if (
                local
                and child not in counts
                and (path.parent / f"{child}.py").is_file()
            ):
                fixtures[child] = False
    return _Provider(fixtures, forwarded, frozenset(local_bases))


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
