"""Measure comments and docstrings across a repository's scanned source."""

import ast
import io
import tokenize
from collections.abc import Iterable
from pathlib import Path

from skylos.core.safe_cache_io import read_project_text_no_symlink, strip_utf8_bom
from skylos.core.source_encoding import (
    ECMASCRIPT_SOURCE_SUFFIXES,
    read_ecmascript_source_no_symlink,
)
from skylos.rules.quality._code_lines import _docstring_spans
from skylos.rules.quality._comment_lines import comment_lines

RULE_ID = "SKY-Q415"
THRESHOLD_PERCENT = 20
_MAX_SOURCE_BYTES = 4_000_000
_PYTHON_SUFFIXES = {".py", ".pyi", ".pyw"}


def _read_source(path: Path, root: Path) -> str | None:
    if path.suffix.lower() in ECMASCRIPT_SOURCE_SUFFIXES:
        try:
            source = read_ecmascript_source_no_symlink(
                path, max_bytes=_MAX_SOURCE_BYTES, project_root=root
            )
        except UnicodeError:
            return None
        if source is not None:
            return source.replace("\r\n", "\n").replace("\r", "\n")
        return None
    source = read_project_text_no_symlink(root, path, max_bytes=_MAX_SOURCE_BYTES)
    return strip_utf8_bom(source) if source is not None else None


def _python_documentation_lines(source: str) -> set[int] | None:
    try:
        tree = ast.parse(source)
        lines = {
            token.start[0]
            for token in tokenize.generate_tokens(io.StringIO(source).readline)
            if token.type == tokenize.COMMENT
        }
    except (SyntaxError, tokenize.TokenError, ValueError, RecursionError):
        return None

    for (start, _), (end, _) in _docstring_spans(tree):
        lines.update(range(start, end + 1))
    return lines


def repository_comment_density(files: Iterable[Path], root: Path) -> dict | None:
    documented = total = 0
    complete = True
    for path in files:
        source = _read_source(path, root)
        if source is None:
            # An unreadable file leaves the denominator unknown.
            return None
        nonblank = {
            row for row, line in enumerate(source.split("\n"), 1) if line.strip()
        }
        if not nonblank:
            continue
        total += len(nonblank)
        lines = (
            _python_documentation_lines(source)
            if path.suffix.lower() in _PYTHON_SUFFIXES
            else comment_lines(path, source)
        )
        if lines is None:
            complete = False
        else:
            documented += len(nonblank & lines)

    if not total or documented * 100 < total * THRESHOLD_PERCENT:
        return None
    percent = 100 * documented / total
    if complete:
        shown_percent = f"{percent:.1f}%"
    else:
        tenths = documented * 1000 // total
        shown_percent = f"at least {tenths / 10:.1f}%"
    return {
        "rule_id": RULE_ID,
        "severity": "LOW",
        "file": str(root),
        "line": 1,
        "col": 1,
        "scope": "repository",
        "message": (
            f"Comments and docstrings cover {shown_percent} of repository "
            f"source lines ({documented:,} of {total:,} nonblank lines)."
        ),
        "metadata": {
            "comment_docstring_lines": documented,
            "total_source_lines": total,
            "percentage": percent,
            "threshold_percentage": THRESHOLD_PERCENT,
            "complete": complete,
        },
    }
