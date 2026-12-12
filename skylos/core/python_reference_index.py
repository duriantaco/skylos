"""What each Python file imports and which dotted names it spells.

Text search confirms its hits against the syntax tree. Many candidates hit the
same files, so each file is parsed and walked once.
"""

from __future__ import annotations

import ast
import functools
import re
from dataclasses import dataclass, field
from pathlib import Path

from skylos.core.notebook_sources import is_notebook, notebook_tree
from skylos.core.safe_cache_io import read_text_no_symlink

_MAX_SOURCE_BYTES = 512 * 1024
_DOTTED_TEXT = re.compile(r"\w+(?:\.\w+)+")


@dataclass(frozen=True)
class ImportedName:
    module: str | None
    level: int
    line: int


@dataclass(frozen=True)
class ReferenceIndex:
    imports: dict[str, list[ImportedName]] = field(default_factory=dict)
    dotted: dict[str, int] = field(default_factory=dict)


def dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not parts or not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def reference_index(file_path: Path) -> ReferenceIndex | None:
    """None when the file cannot be read or parsed."""
    try:
        status = file_path.stat()
    except OSError:
        return None
    return _reference_index(str(file_path), status.st_mtime_ns, status.st_size)


@functools.lru_cache(maxsize=8192)
def _reference_index(
    file_path: str, _mtime_ns: int, _size: int
) -> ReferenceIndex | None:
    source = read_text_no_symlink(
        Path(file_path), max_bytes=_MAX_SOURCE_BYTES, encoding="utf-8", errors="ignore"
    )
    if not source:
        return None
    if is_notebook(file_path):
        tree = notebook_tree(source)
    else:
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError):
            return None
    return _index(tree) if tree is not None else None


def _index(tree: ast.AST) -> ReferenceIndex:
    index = ReferenceIndex()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            found = ImportedName(node.module, node.level, node.lineno)
            for alias in node.names:
                index.imports.setdefault(alias.name, []).append(found)
        elif isinstance(node, ast.Attribute):
            name = dotted_name(node)
            if name:
                index.dotted.setdefault(name, node.lineno)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _DOTTED_TEXT.fullmatch(node.value):
                index.dotted.setdefault(node.value, node.lineno)
    return index
