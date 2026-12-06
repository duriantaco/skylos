"""Function-local Python bindings for dead-code verification.

A name bound inside a function (and not declared ``global`` or ``nonlocal``)
can only be read by that function and the functions nested in it, or by code
that inspects the frame's ``f_locals`` by name. Equal spellings anywhere else
belong to other bindings and cannot keep the local alive.
"""

from __future__ import annotations

import ast
import functools
from pathlib import Path

from skylos.core.safe_cache_io import read_text_no_symlink

_MAX_SOURCE_BYTES = 2_000_000
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef)
_UNBUILT = object()


class _ScopeRecord:
    """What one function holds itself, outside the functions nested in it."""

    __slots__ = ("declared", "bind_sites", "load_lines", "nested")

    def __init__(self):
        self.declared: set[str] = set()
        self.bind_sites: set[tuple[str, int]] = set()
        self.load_lines: dict[str, set[int]] = {}
        self.nested: list[_ScopeRecord] = []

    def add(self, node: ast.AST) -> None:
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            self.declared.update(node.names)
        elif isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Store):
                self.bind_sites.add((node.id, node.lineno))
            elif isinstance(node.ctx, ast.Load):
                self.load_lines.setdefault(node.id, set()).add(node.lineno)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            self.bind_sites.add((node.name, node.lineno))


def _index_scopes(tree: ast.Module) -> dict[ast.AST, _ScopeRecord]:
    """One pass over the module, crediting each node to its innermost function."""
    records: dict[ast.AST, _ScopeRecord] = {}
    stack: list[tuple[ast.AST, _ScopeRecord | None]] = [(tree, None)]
    while stack:
        node, record = stack.pop()
        if isinstance(node, _SCOPES):
            inner = _ScopeRecord()
            records[node] = inner
            if record is not None:
                record.nested.append(inner)
            record = inner
        if record is not None:
            record.add(node)
        stack.extend((child, record) for child in ast.iter_child_nodes(node))
    return records


def _subtree(record: _ScopeRecord) -> list[_ScopeRecord]:
    """A function's own record followed by every function nested inside it."""
    found = [record]
    index = 0
    while index < len(found):
        found.extend(found[index].nested)
        index += 1
    return found


class _ParsedSource:
    """A parsed module plus lookup tables built once per file version."""

    __slots__ = ("tree", "_functions", "_module_reads", "_scopes")

    def __init__(self, tree: ast.Module):
        self.tree = tree
        self._functions = None
        self._module_reads = _UNBUILT
        self._scopes = None

    def functions(self) -> list:
        if self._functions is None:
            self._functions = [
                node for node in ast.walk(self.tree) if isinstance(node, _SCOPES)
            ]
        return self._functions

    def module_reads(self):
        if self._module_reads is _UNBUILT:
            self._module_reads = _index_module_reads(self.tree)
        return self._module_reads

    def scope(self, owner: ast.AST) -> list[_ScopeRecord]:
        if self._scopes is None:
            self._scopes = _index_scopes(self.tree)
        return _subtree(self._scopes[owner])


def _parsed(file_path: str):
    try:
        stat_result = Path(file_path).stat()
    except OSError:
        return None
    return _parse_cached(str(file_path), stat_result.st_mtime_ns, stat_result.st_size)


def parsed_python_source(file_path: str):
    parsed = _parsed(file_path)
    return None if parsed is None else parsed.tree


@functools.lru_cache(maxsize=64)
def _parse_cached(file_path: str, _mtime_ns: int, _size: int):
    source = read_text_no_symlink(file_path, max_bytes=_MAX_SOURCE_BYTES)
    if source is None:
        return None
    try:
        return _ParsedSource(ast.parse(source))
    except (SyntaxError, ValueError):
        return None


def _binding_owner(file_path: str, name: str, line: int):
    """``(scope, owner)`` for the innermost function binding ``name`` at ``line``."""
    parsed = _parsed(file_path)
    if parsed is None or not name or not isinstance(line, int):
        return None, None
    owner = None
    for node in parsed.functions():
        end = getattr(node, "end_lineno", None)
        if end is None or not node.lineno <= line <= end:
            continue
        if owner is None or node.lineno > owner.lineno:
            owner = node
    if owner is None:
        return None, None
    scope = parsed.scope(owner)
    if any(name in record.declared for record in scope):
        return None, None
    if not any((name, line) in record.bind_sites for record in scope):
        return None, None
    return scope, owner


def local_binding_owner(file_path: str, name: str, line: int):
    """The innermost function that binds ``name`` at ``line``, or None."""
    return _binding_owner(file_path, name, line)[1]


def local_binding_span(file_path: str, name: str, line: int):
    owner = local_binding_owner(file_path, name, line)
    if owner is None:
        return None
    return owner.lineno, owner.end_lineno


def local_binding_reads(file_path: str, name: str, line: int):
    """Line numbers where the owning function (or a nested one) reads ``name``.

    Returns None when ``name`` is not a function-local binding at ``line``.
    """
    scope, owner = _binding_owner(file_path, name, line)
    if owner is None:
        return None
    lines: set[int] = set()
    for record in scope:
        lines.update(record.load_lines.get(name, ()))
    return sorted(lines)


_NAMESPACE_READERS = {"globals", "vars", "locals", "eval", "exec", "__import__"}


def _index_module_reads(tree: ast.Module):
    """Bare-name reads per name, or None when the module reads its namespace dynamically."""
    reads: dict[str, set[int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "__dict__":
            return None
        if isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
            reads.setdefault(node.target.id, set()).add(node.lineno)
        if not isinstance(node, ast.Name) or not isinstance(node.ctx, ast.Load):
            continue
        if node.id in _NAMESPACE_READERS:
            return None
        reads.setdefault(node.id, set()).add(node.lineno)
    return reads


def module_binding_reads(file_path: str, name: str):
    """Line numbers where a module reads its own global ``name`` by bare name.

    Returns None when the module cannot be parsed or reads its namespace
    dynamically, so the caller keeps its wider search.
    """
    parsed = _parsed(file_path)
    if parsed is None or not name:
        return None
    reads = parsed.module_reads()
    if reads is None:
        return None
    return sorted(reads.get(name, ()))
