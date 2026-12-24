"""Associate coverage records and changed ranges with source files."""

from __future__ import annotations

import ast
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from skylos.core.document_paths import document_kind
from skylos.core.file_discovery import find_git_root
from skylos.core.inline_directives import comment_family, source_comments
from skylos.core.safe_cache_io import read_project_text_no_symlink
from skylos.core.source_encoding import (
    ECMASCRIPT_SOURCE_SUFFIXES,
    read_ecmascript_source_no_symlink,
)
from skylos.core.test_paths import is_test_code_path
from skylos.coverage.models import ParsedCoverage
from skylos.coverage.paths import is_coverage_excluded

_MAX_SOURCE_BYTES = 2_000_000
_PYTHON_SUFFIXES = {".py", ".pyw"}


@dataclass(frozen=True)
class CoverageScope:
    root: Path
    report_root: Path
    scan_paths: tuple[Path, ...]
    exclude: tuple[str, ...]

    def includes(self, rel: str) -> bool:
        if document_kind(rel) is not None:
            return False
        path = self.root / rel
        return any(path.is_relative_to(item) for item in self.scan_paths)

    def excludes(self, rel: str) -> bool:
        if is_coverage_excluded(rel, self.exclude):
            return True
        path = self.root / rel
        if self.report_root == self.root or not path.is_relative_to(self.report_root):
            return False
        return is_coverage_excluded(
            path.relative_to(self.report_root).as_posix(), self.exclude
        )


def coverage_scope(
    project_root: str | Path,
    *,
    scan_paths: tuple[Path, ...],
    exclude: tuple[str, ...] | list[str],
    load_git_ranges: bool,
) -> CoverageScope:
    report_root = Path(project_root).resolve()
    root = report_root
    if scan_paths or load_git_ranges:
        root = find_git_root(report_root) or report_root
    targets = tuple((report_root / path).resolve() for path in scan_paths)
    return CoverageScope(root, report_root, targets or (report_root,), tuple(exclude))


def _read_changed_source(root: Path, rel: str) -> str | None:
    try:
        if Path(rel).suffix.lower() in ECMASCRIPT_SOURCE_SUFFIXES:
            return read_ecmascript_source_no_symlink(
                rel, project_root=root, max_bytes=_MAX_SOURCE_BYTES
            )
        return read_project_text_no_symlink(root, rel, max_bytes=_MAX_SOURCE_BYTES)
    except UnicodeError:
        return None


def load_changed_ranges(
    changed_ranges: list[dict[str, Any]] | None,
    project_root: Path,
    diff_base: str | None,
) -> list[dict[str, Any]]:
    if changed_ranges is not None or not diff_base:
        return list(changed_ranges or ())
    from skylos.cicd.review import get_changed_line_ranges

    return get_changed_line_ranges(
        diff_base,
        cwd=project_root,
        raise_on_error=True,
        include_deletion_anchors=False,
        include_working_tree=True,
    )


def _parse_range_entry(entry: Any) -> tuple[str, int, int] | None:
    if not isinstance(entry, dict):
        return None
    raw_path = str(entry.get("file") or "").replace("\\", "/")
    path = PurePosixPath(raw_path)
    start = entry.get("start")
    end = entry.get("end")
    if (
        not path.parts
        or path.is_absolute()
        or Path(raw_path).drive
        or ".." in path.parts
        or not isinstance(start, int)
        or not isinstance(end, int)
    ):
        return None
    return path.as_posix(), start, end


def _scoped_range_entry(
    entry: Any, scope: CoverageScope
) -> tuple[str, int, int] | None:
    parsed = _parse_range_entry(entry)
    if parsed is None:
        return None
    rel, start, end = parsed
    if start < 1 or end < start or not scope.includes(rel) or scope.excludes(rel):
        return None
    return parsed


def _reported_lines(candidates: dict[int, int], start: int, end: int) -> Iterable[int]:
    if end - start >= len(candidates):
        return (line for line in candidates if start <= line <= end)
    return (line for line in range(start, end + 1) if line in candidates)


def _source_range(
    root: Path, rel: str, start: int, end: int, bounds: dict[str, int]
) -> range:
    if rel not in bounds:
        source = _read_changed_source(root, rel)
        bounds[rel] = source.count("\n") + 1 if source is not None else 0
    return range(start, min(end, bounds[rel] or start) + 1)


def changed_lines_map(
    ranges: list[dict[str, Any]],
    scope: CoverageScope,
    *,
    parsed: ParsedCoverage,
) -> dict[str, set[int]]:
    by_file: dict[str, set[int]] = {}
    bounds: dict[str, int] = {}
    for entry in ranges:
        parsed_entry = _scoped_range_entry(entry, scope)
        if parsed_entry is None:
            continue
        rel, start, end = parsed_entry
        file_cov = parsed.files.get(rel)
        if file_cov is not None:
            by_file.setdefault(rel, set()).update(
                _reported_lines(file_cov.lines, start, end)
            )
        elif _is_coverage_source(rel):
            by_file.setdefault(rel, set()).update(
                _source_range(scope.root, rel, start, end, bounds)
            )
    return {rel: lines for rel, lines in by_file.items() if lines}


def _js_comments(rel: str, source: str) -> list[tuple[int, str]]:
    try:
        from skylos.visitors.languages.typescript.core import TypeScriptCore
    except ImportError:
        return []
    data = source.encode("utf-8")
    root = TypeScriptCore(rel, data).root_node
    if root is None or root.has_error:
        return []
    comments = []
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == "comment":
            comments.append(
                (
                    node.start_point[0] + 1,
                    data[node.start_byte : node.end_byte].decode("utf-8"),
                )
            )
        else:
            pending.extend(node.named_children)
    return comments


def _noncomment_lines(source: str, comments: list[tuple[int, str]]) -> set[int]:
    rows = source.split("\n")
    nonblank = {number for number, row in enumerate(rows, 1) if row.strip()}
    for start, comment in comments:
        for number, part in enumerate(comment.split("\n"), start):
            if number <= len(rows) and rows[number - 1].strip() == part.strip():
                nonblank.discard(number)
    return nonblank


def _source_comments(rel: str, suffix: str, source: str) -> list[tuple[int, str]]:
    if suffix in ECMASCRIPT_SOURCE_SUFFIXES:
        return _js_comments(rel, source)
    family = comment_family(rel)
    return (source_comments(source, family) or []) if family else []


def _is_coverage_source(rel: str) -> bool:
    from skylos.analyzer import ANALYZED_SOURCE_SUFFIXES

    return Path(
        rel
    ).suffix.lower() in ANALYZED_SOURCE_SUFFIXES and not rel.lower().endswith(
        (".pyi", ".d.ts", ".d.mts", ".d.cts")
    )


def contains_changed_code(root: Path, rel: str, lines: set[int]) -> bool:
    if not lines or is_test_code_path(rel, root):
        return False
    suffix = Path(rel).suffix.lower()
    source = _read_changed_source(root, rel)
    if source is None:
        return True
    if suffix in _PYTHON_SUFFIXES:
        from skylos.rules.quality._code_lines import code_lines

        try:
            return not lines.isdisjoint(code_lines(ast.parse(source), source))
        except (SyntaxError, ValueError, RecursionError):
            return True
    comments = _source_comments(rel, suffix, source)
    return not lines.isdisjoint(_noncomment_lines(source, comments))
