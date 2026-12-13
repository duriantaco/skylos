"""Names a stretch of C# declares.

It errs on the side of "declared", so a member of that name is not mistaken
for the one in use.
"""

from __future__ import annotations

from collections import Counter

from .tokens import KEYWORDS, PRIMITIVES, Token, TokenSource

_VALUE_WORDS = (KEYWORDS - PRIMITIVES) | {
    "and",
    "await",
    "not",
    "or",
    "when",
    "yield",
}
_GENERIC_TEXT = frozenset({",", ".", "?", "[", "]", "::"})
_DECLARED_NEXT = frozenset({"=", ";", ",", ")", "=>", "in", "when", "&&", "||", "{"})
_CLOSERS = frozenset({";", ")", "]", "}", ","})
_OPENERS = frozenset({"(", "[", "{"})


def declared_names(source: TokenSource, first: int, last: int) -> Counter[str]:
    names: Counter[str] = Counter()
    tokens = source.tokens
    for index in range(first, last):
        token = tokens[index]
        if token.text == "=>" and token.kind == "op":
            names.update(_lambda_names(source, index, first))
        elif token.text == "(" and index > first and tokens[index - 1].text == "var":
            names.update(names_within(source, index))
        elif token.kind == "id" and token.text not in KEYWORDS:
            names[token.text] += is_declaration(source, index)
    return names


def _lambda_names(source: TokenSource, arrow: int, first: int) -> list[str]:
    before = arrow - 1
    if before < first:
        return []
    if source.tokens[before].kind == "id":
        return [source.tokens[before].text]
    opening = source.opener(before)
    return names_within(source, opening) if opening >= 0 else []


def names_within(source: TokenSource, opening: int) -> list[str]:
    close = source.closers.get(opening, opening)
    return [
        token.text
        for token in source.tokens[opening + 1 : close]
        if token.kind == "id" and token.text not in KEYWORDS
    ]


def is_declaration(source: TokenSource, index: int) -> bool:
    """A name right after a type: ``string v``, ``is { } v``, ``List<T> v``."""
    if index == 0:
        return False
    tokens = source.tokens
    before = tokens[index - 1]
    if before.kind == "id":
        return before.text not in _VALUE_WORDS
    following = tokens[index + 1].text if index + 1 < len(tokens) else ";"
    return following in _DECLARED_NEXT and _ends_type(source, index, following)


def _ends_type(source: TokenSource, index: int, following: str) -> bool:
    """Whether the punctuation before ``index`` closes a type or a pattern."""
    before = source.tokens[index - 1].text
    if before == ">":
        return _closes_type_arguments(source.tokens, index - 1)
    if before == ")":
        opening = source.opener(index - 1)
        inside = source.tokens[opening + 1 : index - 1]
        return any(token.text == "," for token in inside)
    if before == "}":
        # ``} x = 5;`` is a new statement, ``is { } x`` a declaration.
        return following != "="
    if before == "?":
        return not _ends_ternary(source, index)
    return before == "]"


def _ends_ternary(source: TokenSource, index: int) -> bool:
    """Whether a ``:`` after the name answers a ``?`` before it."""
    tokens = source.tokens
    open_questions = 0
    while index < len(tokens) and tokens[index].text not in _CLOSERS:
        text = tokens[index].text
        if text == ":":
            if open_questions == 0:
                return True
            open_questions -= 1
        elif text == "?" and tokens[index + 1].text not in {".", "["}:
            open_questions += 1
        elif text in _OPENERS:
            index = source.closers.get(index, index)
        index += 1
    return False


def _closes_type_arguments(tokens: list[Token], index: int) -> bool:
    depth = 0
    while index >= 0:
        token = tokens[index]
        if token.text == ">":
            depth += 1
        elif token.text == "<":
            depth -= 1
            if depth == 0:
                return True
        elif token.kind != "id" and token.text not in _GENERIC_TEXT:
            return False
        index -= 1
    return False
