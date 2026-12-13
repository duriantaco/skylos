"""Lambdas and local functions, which may run at any time."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator

from .changes import Changes, find_changes
from .declared import declared_names
from .facts import root_of
from .tokens import KEYWORDS, PAIRS, TokenSource

_EXPRESSION_ENDS = frozenset({",", ";", ")", "]", "}"})


def closure_changes(source: TokenSource, declared: Counter[str]) -> Changes:
    """Changes made inside closures. Variables that exist only inside one do
    not count."""
    total = Changes()
    for first, last in _closure_ranges(source):
        changes = find_changes(source, first, last)
        own = declared_names(source, first, last)
        inside = {name for name, count in own.items() if 0 < count == declared[name]}
        total.written.update(+changes.written - Counter(dict.fromkeys(inside, 10**6)))
        total.members |= changes.members
        total.touched |= {
            path for path in changes.touched if root_of(path) not in inside
        }
    return total


def _closure_ranges(source: TokenSource) -> Iterator[tuple[int, int]]:
    for index, token in enumerate(source.tokens):
        if token.text == "delegate" or (token.text == "=>" and token.kind == "op"):
            yield index + 1, _expression_last(source, index + 1)
        elif token.text == "{" and _is_local_function(source, index):
            yield index, source.closers.get(index, len(source.tokens))


def _expression_last(source: TokenSource, index: int) -> int:
    tokens = source.tokens
    while index < len(tokens) and tokens[index].text not in _EXPRESSION_ENDS:
        if tokens[index].text in PAIRS:
            index = source.closers.get(index, len(tokens))
        index += 1
    return index


def _is_local_function(source: TokenSource, brace: int) -> bool:
    """``T Name(...) {``; ``if (...) {`` has a keyword before its ``(``."""
    opening = source.opener(brace - 1) if brace >= 4 else -1
    if opening < 2:
        return False
    name, before = source.tokens[opening - 1], source.tokens[opening - 2]
    return (
        name.kind == "id"
        and name.text not in KEYWORDS
        and (before.kind == "id" or before.text in {">", "]", "?"})
        and before.text != "new"
    )
