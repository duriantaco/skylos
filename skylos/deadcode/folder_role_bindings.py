"""Python bindings that a test, example or benchmark folder cannot make live.

A folder role says who may call or read a file's top-level definitions: a
test runner, a person running an example, a benchmark harness. It says
nothing about an import or a function local that nothing reads, so those
are judged like library code. The exceptions are the imported names pytest
and unittest read from a test module's namespace without a visible read.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from skylos.analysis.ast_cache import MODE_STRICT, load_python_module

_FUNCTION_TYPES = frozenset({"function", "method"})
_FIXTURE_NAME_CALLS = frozenset({"usefixtures", "getfixturevalue", "lazy_fixture"})
_MAX_BASE_DEPTH = 16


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
    fixture_requests: dict[str, frozenset[str]],
) -> str | None:
    """Why pytest or unittest reads this imported name from a test module."""
    if getattr(definition, "type", None) != "import":
        return None
    path = Path(str(definition.filename))
    target = str(definition.name)
    binding = str(getattr(definition, "binding_name", "") or definition.simple_name)
    reason = _collected_name_reason(path, target, binding) or (
        _imported_definition_reason(definitions.get(target), definitions)
    )
    if reason is None and binding in _fixture_requests(path, fixture_requests):
        reason = "pytest fixture requested by name in this module"
    return reason


def _collected_name_reason(path: Path, target: str, binding: str) -> str | None:
    if path.name == "conftest.py" and "." in target:
        return "conftest import pytest may load as a fixture or hook"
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


def _fixture_requests(path: Path, cache: dict[str, frozenset[str]]) -> frozenset[str]:
    key = str(path)
    requests = cache.get(key)
    if requests is None:
        _, tree = load_python_module(path, MODE_STRICT)
        requests = frozenset() if tree is None else _requested_names(tree)
        cache[key] = requests
    return requests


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
