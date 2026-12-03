"""Verify that each credited refactor retained an existing duplicate pair."""

from __future__ import annotations

import ast
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from skylos.cicd.policy import read_base_blob
from skylos.config import ConfigError
from skylos.core.source_encoding import (
    ECMASCRIPT_SOURCE_SUFFIXES,
    decode_ecmascript_source,
)
from skylos.core.test_paths import _uses_test_framework
from skylos.coverage.models import RefactorExemptions
from skylos.coverage.refactor import RefactorComparison, load_refactor_comparison
from skylos.coverage.source import CoverageScope
from skylos.duplication.discovery import _MAX_SOURCE_BYTES, SourceScope
from skylos.duplication.models import (
    DuplicateBlock,
    DuplicationMatchResult,
    TokenizedFile,
)
from skylos.duplication.tokenizer import tokenize_source

if TYPE_CHECKING:
    from skylos.duplication.evaluate import DuplicationOptions


@dataclass(frozen=True)
class _Span:
    file: str
    start: int
    end: int

    def bounds(self, lines: tuple[int, ...]) -> tuple[int, int]:
        return bisect_left(lines, self.start), bisect_right(lines, self.end)

    def intersects(self, other: _Span) -> bool:
        return (
            self.file == other.file
            and self.start <= other.end
            and other.start <= self.end
        )


def _base_python_test(path: Path, source: str) -> bool:
    if path.suffix.lower() not in {".py", ".pyw"}:
        return False
    stem = path.stem.lower()
    if not stem.startswith("test_") and not stem.endswith("_test"):
        return False
    try:
        return _uses_test_framework(ast.parse(source))
    except (SyntaxError, ValueError, RecursionError):
        return True


def _read_base_source(comparison: RefactorComparison, relative: str) -> str | None:
    try:
        payload = read_base_blob(
            comparison.context,
            comparison.base_commit,
            relative,
            max_bytes=_MAX_SOURCE_BYTES,
            label="duplication source",
        )
        if payload is None:
            return None
        if Path(relative).suffix.lower() in ECMASCRIPT_SOURCE_SUFFIXES:
            return decode_ecmascript_source(payload)
        return payload.decode("utf-8")
    except (ConfigError, UnicodeError):
        return None


class _BaseSources:
    def __init__(
        self,
        scope: CoverageScope,
        comparison: RefactorComparison,
        options: DuplicationOptions,
    ) -> None:
        self.comparison = comparison
        self.scope = SourceScope(scope, options.discovery)
        self.options = options
        self._files: dict[str, TokenizedFile | None] = {}
        self._spans: dict[_Span, _Span | None] = {}

    def span(
        self, span: _Span, file: TokenizedFile, exemptions: RefactorExemptions
    ) -> _Span | None:
        if span not in self._spans:
            self._spans[span] = _base_span(span, file, self, exemptions)
        return self._spans[span]

    def file(self, relative: str) -> TokenizedFile | None:
        if relative not in self._files:
            self._files[relative] = self._load(relative)
        return self._files[relative]

    def _load(self, relative: str) -> TokenizedFile | None:
        scope = self.scope.scope
        path = scope.root / relative
        if not scope.includes(relative) or self.scope.excludes(path):
            return None
        source = _read_base_source(self.comparison, relative)
        if source is None:
            return None
        if not self.options.include_tests and (
            self.scope.is_test(path) or _base_python_test(path, source)
        ):
            return None
        return tokenize_source(
            relative,
            source,
            ignore_identifiers=self.options.ignore_identifiers,
            ignore_literals=self.options.ignore_literals,
        )


def _original_tokens(
    span: _Span,
    token_lines: tuple[int, ...],
    comparison: RefactorComparison,
    exemptions: RefactorExemptions,
) -> tuple[str, tuple[int, ...]] | None:
    mapped = exemptions.origins.get(span.file, {})
    paths: set[str] = set()
    original_lines: dict[int, int] = {}
    for line in set(token_lines):
        origin = mapped.get(line) or comparison.original_line(span.file, line)
        if origin is None:
            return None
        path, original_line = origin
        paths.add(path)
        original_lines[line] = original_line
    if len(paths) != 1:
        return None
    return paths.pop(), tuple(original_lines[line] for line in token_lines)


def _base_span(
    span: _Span,
    file: TokenizedFile,
    sources: _BaseSources,
    exemptions: RefactorExemptions,
) -> _Span | None:
    start, end = span.bounds(file.lines)
    origin = _original_tokens(
        span, file.lines[start:end], sources.comparison, exemptions
    )
    if origin is None:
        return None
    original_path, original_lines = origin
    base = sources.file(original_path)
    if base is None or base.family != file.family:
        return None
    original = _Span(original_path, original_lines[0], original_lines[-1])
    first, last = original.bounds(base.lines)
    if base.lines[first:last] != original_lines:
        return None
    if base.tokens[first:last] != file.tokens[start:end]:
        return None
    return original


def _preexisting_pair(
    first: _Span,
    second: _Span,
    by_path: dict[str, TokenizedFile],
    sources: _BaseSources,
    exemptions: RefactorExemptions,
) -> bool:
    prior_first = sources.span(first, by_path[first.file], exemptions)
    prior_second = sources.span(second, by_path[second.file], exemptions)
    return (
        prior_first is not None
        and prior_second is not None
        and not prior_first.intersects(prior_second)
    )


def _touches(span: _Span, candidates: dict[str, tuple[int, ...]]) -> tuple[int, ...]:
    lines = candidates.get(span.file, ())
    start, end = span.bounds(lines)
    return lines[start:end]


def _confirmed_lines(
    blocks: list[DuplicateBlock],
    by_path: dict[str, TokenizedFile],
    sources: _BaseSources,
    exemptions: RefactorExemptions,
) -> dict[str, set[int]]:
    candidates = {
        file: tuple(sorted(lines)) for file, lines in exemptions.exempt_lines.items()
    }
    confirmed: dict[str, set[int]] = defaultdict(set)
    new_support: dict[str, set[int]] = defaultdict(set)
    for block in blocks:
        first = _Span(block.file_a, block.start_a, block.end_a)
        second = _Span(block.file_b, block.start_b, block.end_b)
        left, right = _touches(first, candidates), _touches(second, candidates)
        if not left and not right:
            continue
        known = _preexisting_pair(first, second, by_path, sources, exemptions)
        touched = confirmed if known else new_support
        touched[first.file].update(left)
        touched[second.file].update(right)
    return {
        file: lines.difference(new_support[file]) for file, lines in confirmed.items()
    }


def refactor_exemptions_for_duplication(
    scope: CoverageScope,
    diff_base: str,
    changed_lines: dict[str, set[int]],
    *,
    by_path: dict[str, TokenizedFile],
    match: DuplicationMatchResult,
    options: DuplicationOptions,
) -> RefactorExemptions:
    """Credit duplicated refactor lines only when their pairs existed before."""
    result = RefactorExemptions()
    if not options.refactor_aware or not changed_lines:
        return result
    comparison = load_refactor_comparison(scope.root, diff_base)
    if comparison is None:
        return result
    exemptions = comparison.exemptions_for(changed_lines)
    if not exemptions.exempt_lines:
        return result
    sources = _BaseSources(scope, comparison, options)
    confirmed = _confirmed_lines(match.blocks, by_path, sources, exemptions)
    for file, reasons in exemptions.exempt_lines.items():
        duplicated = match.duplicated_lines.get(file, ())
        existing = confirmed.get(file, ())
        for line, reason in reasons.items():
            if line not in duplicated or line in existing:
                result.add(file, line, reason)
    return result
