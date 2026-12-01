"""Physical lines touched by real comments in non-Python source."""

from __future__ import annotations

import re
from bisect import bisect_right
from pathlib import Path

from skylos.core.inline_directives import comment_family, source_comments
from skylos.core.source_encoding import ECMASCRIPT_SOURCE_SUFFIXES

_TREE_SITTER_SUFFIXES = ECMASCRIPT_SOURCE_SUFFIXES | {".rb", ".swift"}
_OTHER_LINE_SEPARATORS = re.compile(r"[\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")


def comment_lines(path: Path, source: str) -> set[int] | None:
    """Return one-based comment lines, or ``None`` when classification is unsafe."""
    # Use the same physical rows for CRLF, CR and LF input across lexers.
    if _OTHER_LINE_SEPARATORS.search(source):
        return None
    source = source.replace("\r\n", "\n").replace("\r", "\n")
    suffix = path.suffix.lower()
    if suffix == ".sql":
        return _sql_comments(source)
    family = comment_family(path)
    if suffix in _TREE_SITTER_SUFFIXES or family == "c":
        return _parsed_comments(path, suffix, source, cpp=family == "c")
    if family is None:
        return None
    markers = ("#",) if family == "shell" else ("//", "/*", "#")
    if not any(marker in source for marker in markers):
        return set()
    try:
        comments = source_comments(source, family)
    except RecursionError:
        return None
    if comments is None:
        return None
    return {
        row
        for start, comment in comments
        for row in range(start, start + comment.count("\n") + 1)
    }


def _parsed_comments(
    path: Path, suffix: str, source: str, *, cpp: bool
) -> set[int] | None:
    markers = ("#", "=begin") if suffix == ".rb" else ("//", "/*")
    if not any(marker in source for marker in markers) and not (
        cpp and "\\\n" in source
    ):
        return set()
    try:
        encoded = source.encode("utf-8")
        if suffix == ".rb":
            from skylos.visitors.languages.ruby.core import parse

            root = parse(encoded)
        elif suffix == ".swift":
            from skylos.visitors.languages.swift.core import parse

            tree = parse(encoded)
            root = tree.root_node if tree is not None else None
        elif cpp:
            from tree_sitter import Parser

            from skylos.visitors.languages.cpp.core import CPP_LANG

            root = Parser(CPP_LANG).parse(encoded).root_node if CPP_LANG else None
        else:
            from skylos.visitors.languages.typescript.core import TypeScriptCore

            root = TypeScriptCore(str(path), encoded).root_node
    except (ImportError, ValueError, TypeError, RuntimeError):
        return None
    if root is None or root.has_error:
        return None
    rows: set[int] = set()
    nodes = [root]
    while nodes:
        node = nodes.pop()
        if node.type in {"comment", "multiline_comment"}:
            first = node.start_point[0]
            last, column = node.end_point
            # An exclusive end at column zero belongs to the preceding row.
            rows.update(range(first + 1, last + 1 + bool(column)))
        else:
            nodes.extend(node.named_children)
    return rows


def _sql_comments(source: str) -> set[int] | None:
    if "--" not in source and "/*" not in source:
        return set()
    try:
        from pglast import scan
        from pglast.parser import ParseError
    except ImportError:
        return None
    try:
        if "\\" in source:
            from skylos.visitors.languages.postgresql_script import parse_script

            # The SQL lexer must never interpret COPY data rows as SQL comments.
            source, _ = parse_script(source)
        tokens = scan(source)
    except (ParseError, ValueError):
        return None
    line_starts = [0, *(match.end() for match in re.finditer("\n", source))]
    return {
        row
        for token in tokens
        if token.name in {"SQL_COMMENT", "C_COMMENT"}
        for row in range(
            bisect_right(line_starts, token.start),
            bisect_right(line_starts, token.end) + 1,
        )
    }
