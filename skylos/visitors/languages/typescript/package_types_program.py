"""Transitive TypeScript program file discovery for declaration emit proof."""

from __future__ import annotations

import os
import re
from collections import deque
from pathlib import Path

from skylos.core.js_ast import first_call_argument

_MAX_SOURCE_BYTES = 2_000_000
_MAX_PROGRAM_FILES = 16_384
_SKIP_PARTS = frozenset({"node_modules", "bower_components", "jspm_packages"})
_STRING_FRAGMENT_TYPES = frozenset({"string_fragment", "escape_sequence"})
_TRIPLE_SLASH_PATH_RE = re.compile(
    r"""///\s*<reference\s+path\s*=\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)')"""
)


def _node_text(source: bytes, node) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _string_literal_value(source: bytes, node) -> str | None:
    if node is None:
        return None
    if node.type == "string":
        parts = [
            _node_text(source, child)
            for child in node.children
            if child.type in _STRING_FRAGMENT_TYPES
        ]
        return "".join(parts) if parts else _node_text(source, node).strip("'\"")
    if node.type == "template_string":
        if any(child.type == "template_substitution" for child in node.named_children):
            return None
        return _node_text(source, node).strip("`")
    return None


def _specifier_from_call(source: bytes, node) -> str | None:
    func = node.child_by_field_name("function")
    if func is None:
        return None
    is_import = func.type == "import"
    is_require = func.type == "identifier" and _node_text(source, func) == "require"
    if not (is_import or is_require):
        return None
    args = node.child_by_field_name("arguments")
    first = first_call_argument(args)
    if first is None:
        return None
    return _string_literal_value(source, first)


def _specifier_from_import_type(source: bytes, node) -> str | None:
    source_node = node.child_by_field_name("source")
    if source_node is not None:
        return _string_literal_value(source, source_node)
    for child in node.named_children:
        if child.type == "string":
            return _string_literal_value(source, child)
    return None


def _specifiers_from_import_export(source: bytes, node) -> list[str]:
    spec = _string_literal_value(source, node.child_by_field_name("source"))
    if spec:
        return [spec]
    for child in node.named_children:
        if child.type == "import_require_clause":
            req_spec = _string_literal_value(source, child.child_by_field_name("source"))
            if req_spec:
                return [req_spec]
    return []


def _specifiers_from_comment(source: bytes, node) -> list[str]:
    text = _node_text(source, node)
    if "<reference" not in text:
        return []
    found: list[str] = []
    for match in _TRIPLE_SLASH_PATH_RE.finditer(text):
        raw = match.group(1) or match.group(2) or ""
        if raw:
            found.append(raw if raw.startswith((".", "/")) else f"./{raw}")
    return found


def _specifiers_from_node(source: bytes, node) -> list[str]:
    ntype = node.type
    if ntype in {"import_statement", "export_statement"}:
        return _specifiers_from_import_export(source, node)
    if ntype == "import_type":
        spec = _specifier_from_import_type(source, node)
        return [spec] if spec else []
    if ntype == "call_expression":
        spec = _specifier_from_call(source, node)
        return [spec] if spec else []
    if ntype == "comment":
        return _specifiers_from_comment(source, node)
    return []


def _is_readable_source_file(file_path: str) -> bool:
    try:
        path = Path(file_path)
        return (
            not path.is_symlink()
            and path.is_file()
            and path.stat().st_size <= _MAX_SOURCE_BYTES
        )
    except OSError:
        return False


def _collect_ast_specifiers(source: bytes, root) -> tuple[str, ...]:
    specs: list[str] = []
    seen: set[str] = set()
    stack = [root]
    while stack:
        node = stack.pop()
        for spec in _specifiers_from_node(source, node):
            if spec not in seen:
                seen.add(spec)
                specs.append(spec)
        if node.named_children:
            stack.extend(reversed(node.named_children))
    return tuple(specs)


def extract_static_module_specifiers(file_path: str) -> tuple[str, ...]:
    """Extract static TS/JS import, export, require, and reference specifiers."""
    if not _is_readable_source_file(file_path):
        return ()
    from .analysis import _load_entry_config_ast

    source, root = _load_entry_config_ast(file_path)
    if source is None or root is None:
        return ()
    return _collect_ast_specifiers(source, root)


def _is_project_source(real_target: str, project_str: str) -> bool:
    if any(part in _SKIP_PARTS for part in Path(real_target).parts):
        return False
    try:
        return os.path.commonpath((real_target, project_str)) == project_str
    except ValueError:
        return False


def _enqueue_spec_targets(
    curr: str,
    specs: tuple[str, ...],
    resolver,
    project_str: str,
    state: tuple[set[str], deque[str]],
) -> None:
    from .analysis import resolve_ts_module

    visited, queue = state
    for spec in specs:
        if len(visited) >= _MAX_PROGRAM_FILES:
            return
        resolved = resolve_ts_module(spec, curr, resolver)
        if resolved is None:
            continue
        real_target = os.path.realpath(resolved)
        if real_target in visited or not _is_project_source(real_target, project_str):
            continue
        visited.add(real_target)
        queue.append(real_target)


def expand_tsconfig_program_files(
    root_files: list[str],
    project_root: Path,
    *,
    memo: dict | None = None,
) -> frozenset[str]:
    """Follow static module imports from tsconfig root files (bounded O(V+E))."""
    if not root_files:
        return frozenset()
    from .resolve import MonorepoResolver

    cache = memo if memo is not None else {}
    resolver = cache.get("resolver")
    if resolver is None:
        resolver = MonorepoResolver(str(project_root), snapshot=True)
        cache["resolver"] = resolver
    spec_cache: dict[str, tuple[str, ...]] = cache.setdefault("specs", {})

    project_str = os.path.realpath(str(project_root))
    visited: set[str] = set(root_files)
    queue: deque[str] = deque(root_files)
    state = (visited, queue)
    while queue and len(visited) < _MAX_PROGRAM_FILES:
        curr = queue.popleft()
        specs = spec_cache.get(curr)
        if specs is None:
            specs = extract_static_module_specifiers(curr)
            spec_cache[curr] = specs
        _enqueue_spec_targets(curr, specs, resolver, project_str, state)
    return frozenset(visited)
