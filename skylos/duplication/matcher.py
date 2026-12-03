"""Exact token matching with rolling-hash candidates and bounded verification."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from itertools import combinations

from skylos.duplication.models import (
    DuplicateBlock,
    DuplicationLimitExceeded,
    DuplicationMatchResult,
    TokenizedFile,
)

try:
    import skylos_fast as _native
except ImportError:
    _native = None

_rust_find_duplicated_blocks = getattr(_native, "find_duplicated_blocks", None)
_rust_limit_error = getattr(_native, "DuplicationLimitExceeded", None)

_MAX_INDEX_TOKENS = 2_000_000
_MAX_VERIFICATION_WORK = 10_000_000
_MAX_BLOCK_PAIRS = 50_000
_WORK_LIMIT_MESSAGE = "Duplication matching exceeded its candidate verification limit"
_BLOCK_LIMIT_MESSAGE = "Duplication matching exceeded its block pair limit"
_MOD64 = (1 << 64) - 1
_BASE = 1315423911

_Position = tuple[int, int]
_TokenMatch = tuple[int, int, int, int, int]


@dataclass
class _VerificationBudget:
    remaining: int

    def spend(self, units: int) -> None:
        self.remaining -= units
        if self.remaining < 0:
            raise DuplicationLimitExceeded(_WORK_LIMIT_MESSAGE)


def _token_ids(files: list[TokenizedFile]) -> list[list[int]]:
    vocab: dict[str, int] = {}
    return [
        [vocab.setdefault(token, len(vocab) + 1) for token in item.tokens]
        for item in files
    ]


def _rolling_window_hashes(ids: list[int], window: int) -> list[int]:
    count = len(ids) - window + 1
    if count <= 0:
        return []
    power = pow(_BASE, window - 1, 1 << 64)
    digest = 0
    for idx in range(window):
        digest = ((digest * _BASE) + ids[idx]) & _MOD64
    hashes = [digest]
    for start in range(1, count):
        leaving = (ids[start - 1] * power) & _MOD64
        digest = (((digest - leaving) * _BASE) + ids[start + window - 1]) & _MOD64
        hashes.append(digest)
    return hashes


def _build_buckets(encoded: list[list[int]], window: int) -> dict[int, list[_Position]]:
    buckets: dict[int, list[_Position]] = defaultdict(list)
    for file_idx, ids in enumerate(encoded):
        for pos, digest in enumerate(_rolling_window_hashes(ids, window)):
            buckets[digest].append((file_idx, pos))
    return buckets


def _matching_prefix(
    ids_a: list[int],
    ids_b: list[int],
    pos_a: int,
    pos_b: int,
    *,
    window: int,
    limit: int,
    budget: _VerificationBudget,
) -> int:
    budget.spend(window)
    if ids_a[pos_a : pos_a + window] != ids_b[pos_b : pos_b + window]:
        return 0
    length = window
    while length < limit:
        budget.spend(1)
        if ids_a[pos_a + length] != ids_b[pos_b + length]:
            break
        length += 1
    return length


def _match_length(
    encoded: list[list[int]],
    first: _Position,
    second: _Position,
    window: int,
    budget: _VerificationBudget,
) -> int:
    f1, p1 = first
    f2, p2 = second
    ids_a, ids_b = encoded[f1], encoded[f2]
    limit = min(len(ids_a) - p1, len(ids_b) - p2)
    gap = p2 - p1 if f1 == f2 else None
    if gap is not None:
        limit = min(limit, gap)
    left_matches = p1 > 0 and p2 > 0 and ids_a[p1 - 1] == ids_b[p2 - 1]
    if limit < window or (left_matches and limit != gap):
        return 0

    length = _matching_prefix(
        ids_a, ids_b, p1, p2, window=window, limit=limit, budget=budget
    )
    # A same-file match that fills its gap cannot extend left without overlap.
    if left_matches and length != gap:
        return 0
    return length


def _span_lines(lines: tuple[int, ...], start: int, length: int) -> set[int]:
    return set(lines[start : start + length])


def _verified_match(
    encoded: list[list[int]],
    files: list[TokenizedFile],
    first: _Position,
    second: _Position,
    *,
    min_tokens: int,
    min_lines: int,
    budget: _VerificationBudget,
) -> _TokenMatch | None:
    length = _match_length(encoded, first, second, min_tokens, budget)
    if length < min_tokens:
        return None
    f1, p1 = first
    f2, p2 = second
    span_a = _span_lines(files[f1].lines, p1, length)
    span_b = _span_lines(files[f2].lines, p2, length)
    if min(len(span_a), len(span_b)) < min_lines:
        return None
    return f1, p1, f2, p2, length


def _find_python_matches(
    encoded: list[list[int]],
    files: list[TokenizedFile],
    min_tokens: int,
    min_lines: int,
) -> list[_TokenMatch]:
    budget = _VerificationBudget(_MAX_VERIFICATION_WORK)
    matches: list[_TokenMatch] = []
    for bucket in _build_buckets(encoded, min_tokens).values():
        budget.spend(len(bucket) * (len(bucket) - 1) // 2)
        for first, second in combinations(bucket, 2):
            match = _verified_match(
                encoded,
                files,
                first,
                second,
                min_tokens=min_tokens,
                min_lines=min_lines,
                budget=budget,
            )
            if match is None:
                continue
            matches.append(match)
            if len(matches) > _MAX_BLOCK_PAIRS:
                raise DuplicationLimitExceeded(_BLOCK_LIMIT_MESSAGE)
    return matches


def _find_family_matches(
    files: list[TokenizedFile], min_tokens: int, min_lines: int
) -> tuple[list[_TokenMatch], bool]:
    encoded = _token_ids(files)
    if _rust_find_duplicated_blocks is None or _rust_limit_error is None:
        return _find_python_matches(encoded, files, min_tokens, min_lines), False
    try:
        matches = _rust_find_duplicated_blocks(
            [(ids, item.lines) for ids, item in zip(encoded, files, strict=True)],
            min_tokens,
            min_lines,
            _MAX_VERIFICATION_WORK,
            _MAX_BLOCK_PAIRS,
        )
    except _rust_limit_error as error:
        raise DuplicationLimitExceeded(str(error)) from error
    return matches, True


def _record_match(
    files: list[TokenizedFile],
    match: _TokenMatch,
    result: DuplicationMatchResult,
) -> None:
    f1, p1, f2, p2, length = match
    file_a, file_b = files[f1], files[f2]
    lines_a = _span_lines(file_a.lines, p1, length)
    lines_b = _span_lines(file_b.lines, p2, length)
    result.duplicated_lines.setdefault(file_a.path, set()).update(lines_a)
    result.duplicated_lines.setdefault(file_b.path, set()).update(lines_b)
    result.blocks.append(
        DuplicateBlock(
            file_a=file_a.path,
            start_a=file_a.lines[p1],
            end_a=file_a.lines[p1 + length - 1],
            file_b=file_b.path,
            start_b=file_b.lines[p2],
            end_b=file_b.lines[p2 + length - 1],
            lines=min(len(lines_a), len(lines_b)),
            tokens=length,
            family=file_a.family,
        )
    )


def _block_order(block: DuplicateBlock) -> tuple:
    return (
        -block.lines,
        -block.tokens,
        block.file_a,
        block.start_a,
        block.file_b,
        block.start_b,
        block.end_a,
        block.end_b,
    )


def _eligible_families(
    files: list[TokenizedFile], min_tokens: int, min_lines: int
) -> dict[str, list[TokenizedFile]]:
    by_family: dict[str, list[TokenizedFile]] = defaultdict(list)
    token_count = 0
    for item in files:
        if len(item.tokens) < min_tokens or len(item.meaningful_lines) < min_lines:
            continue
        token_count += len(item.tokens)
        if token_count > _MAX_INDEX_TOKENS:
            raise DuplicationLimitExceeded(
                "Duplication matching exceeded its token index limit"
            )
        by_family[item.family].append(item)
    return by_family


def find_duplicates(
    files: list[TokenizedFile],
    *,
    min_tokens: int = 50,
    min_lines: int = 10,
) -> DuplicationMatchResult:
    """Find verified maximal blocks or raise if the comparison exceeds a limit."""
    if min_tokens < 1 or min_lines < 1:
        raise ValueError(
            "Duplication matching requires positive token and line thresholds"
        )
    result = DuplicationMatchResult()
    for family_files in _eligible_families(files, min_tokens, min_lines).values():
        matches, used_rust = _find_family_matches(family_files, min_tokens, min_lines)
        if len(result.blocks) + len(matches) > _MAX_BLOCK_PAIRS:
            raise DuplicationLimitExceeded(_BLOCK_LIMIT_MESSAGE)
        result.used_rust |= used_rust
        for match in matches:
            _record_match(family_files, match, result)

    result.blocks.sort(key=_block_order)
    return result
