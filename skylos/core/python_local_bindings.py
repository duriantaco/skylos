"""Function-local Python bindings for dead-code verification.

A name bound inside a function (and not declared ``global`` or ``nonlocal``)
can only be read by that function and the functions nested in it, or by code
that inspects the frame's ``f_locals`` by name. Equal spellings anywhere else
belong to other bindings and cannot keep the local alive.
"""

from __future__ import annotations

import ast
import functools
from dataclasses import dataclass, field
from pathlib import Path

from skylos.analysis.ast_cache import parse_shared, register_dependent_clear
from skylos.core.safe_cache_io import read_text_no_symlink

_MAX_SOURCE_BYTES = 2_000_000
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef)
_NAMESPACE_READERS = {
    "__doc__",
    "__import__",
    "dir",
    "eval",
    "exec",
    "globals",
    "locals",
    "vars",
}


@dataclass
class _FunctionNames:
    """What one function, nested ones included, does with bare names."""

    outer: set[str] = field(default_factory=set)
    bound: set[tuple[str, int]] = field(default_factory=set)
    read: dict[str, set[int]] = field(default_factory=dict)


def _is_dynamic_namespace_node(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == "__dict__":
        return True
    if isinstance(node, ast.Call):
        name = getattr(node.func, "attr", getattr(node.func, "id", None))
        return name == "Fire" and not node.args and not node.keywords
    return False


class _PythonSource:
    """One parsed file; each question about its names is answered by one walk."""

    def __init__(self, tree: ast.Module):
        self.tree = tree
        self._names: dict[ast.AST, _FunctionNames] = {}

    @functools.cached_property
    def functions(self) -> list[ast.AST]:
        return [node for node in ast.walk(self.tree) if isinstance(node, _SCOPES)]

    def owner(self, line: int):
        """The innermost function whose lines include ``line``."""
        owner = None
        for node in self.functions:
            if node.end_lineno is None or not node.lineno <= line <= node.end_lineno:
                continue
            if owner is None or node.lineno > owner.lineno:
                owner = node
        return owner

    def names(self, function) -> _FunctionNames:
        names = self._names.get(function)
        if names is not None:
            return names
        names = self._names[function] = _FunctionNames()
        for node in ast.walk(function):
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                names.outer.update(node.names)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                names.bound.add((node.name, node.lineno))
            elif isinstance(node, ast.Name):
                if isinstance(node.ctx, ast.Store):
                    names.bound.add((node.id, node.lineno))
                elif isinstance(node.ctx, ast.Load):
                    names.read.setdefault(node.id, set()).add(node.lineno)
        return names

    @functools.cached_property
    def module_reads(self) -> dict[str, set[int]] | None:
        """Every bare-name read, or None when the namespace is read dynamically."""
        reads: dict[str, set[int]] = {}
        for node in ast.walk(self.tree):
            if _is_dynamic_namespace_node(node):
                return None
            if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                reads.setdefault(node.target.id, set()).add(node.lineno)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.id in _NAMESPACE_READERS:
                    return None
                reads.setdefault(node.id, set()).add(node.lineno)
        return reads


def parsed_python_source(file_path: str):
    parsed = _parsed(file_path)
    return parsed.tree if parsed is not None else None


def _parsed(file_path: str) -> _PythonSource | None:
    try:
        stat_result = Path(file_path).stat()
    except OSError:
        return None
    return _parse_cached(str(file_path), stat_result.st_mtime_ns, stat_result.st_size)


@functools.lru_cache(maxsize=64)
def _parse_cached(file_path: str, _mtime_ns: int, _size: int) -> _PythonSource | None:
    source = read_text_no_symlink(file_path, max_bytes=_MAX_SOURCE_BYTES)
    if source is None:
        return None
    try:
        return _PythonSource(parse_shared(file_path, source))
    except (SyntaxError, ValueError):
        return None


register_dependent_clear(_parse_cached.cache_clear)


def _local_binding(file_path: str, name: str, line: int):
    """(function, its names) when ``name`` is bound locally at ``line``."""
    parsed = _parsed(file_path)
    if parsed is None or not name or not isinstance(line, int):
        return None
    owner = parsed.owner(line)
    if owner is None:
        return None
    names = parsed.names(owner)
    if name in names.outer or (name, line) not in names.bound:
        return None
    return owner, names


def local_binding_owner(file_path: str, name: str, line: int):
    """The innermost function that binds ``name`` at ``line``, or None."""
    binding = _local_binding(file_path, name, line)
    return binding[0] if binding is not None else None


def local_binding_span(file_path: str, name: str, line: int):
    owner = local_binding_owner(file_path, name, line)
    if owner is None:
        return None
    return owner.lineno, owner.end_lineno


def local_binding_reads(file_path: str, name: str, line: int):
    """Line numbers where the owning function (or a nested one) reads ``name``.

    Returns None when ``name`` is not a function-local binding at ``line``.
    """
    binding = _local_binding(file_path, name, line)
    if binding is None:
        return None
    return sorted(binding[1].read.get(name, ()))


def module_binding_reads(file_path: str, name: str):
    """Line numbers where a module reads its own global ``name`` by bare name.

    Returns None when the module cannot be parsed or reads its namespace
    dynamically, so the caller keeps its wider search.
    """
    parsed = _parsed(file_path)
    if parsed is None or not name or parsed.module_reads is None:
        return None
    return sorted(parsed.module_reads.get(name, ()))
