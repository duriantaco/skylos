"""Kotlin ``if``, ``when``, ``try`` and loops, read from masked code."""

from __future__ import annotations

import re
from dataclasses import dataclass

from skylos.visitors.languages.kotlin._lex import KotlinSource
from skylos.visitors.languages.kotlin._syntax import (
    IDENT_RE,
    TOKEN_RE,
    Span,
    continues,
    skip_space,
    top_tokens,
    trim,
)

_BRANCH_ENDS = frozenset({")", "]", "}", ",", ";", "else"})
_LOOP_NAMES_RE = re.compile(
    r"\s*(?:\((?P<several>[^()]*)\)|(?P<one>`[^`\n]+`|[^\W\d]\w*)\s*(?::[^()]*?)?)\s*\bin\b"
)
_WHEN_SUBJECT_RE = re.compile(r"\s*val\s+(?P<name>[^\W\d]\w*)[^=]*=(?!=)")
_ARROW_RE = re.compile(r"\s*->")


@dataclass(frozen=True)
class IfForm:
    start: int
    condition: Span
    then: Span
    other: Span | None
    end: int


@dataclass(frozen=True)
class WhenEntry:
    head: Span
    is_else: bool
    body: Span


@dataclass(frozen=True)
class WhenForm:
    start: int
    subject: Span | None
    subject_name: str | None
    entries: tuple[WhenEntry, ...]
    end: int


@dataclass(frozen=True)
class TryForm:
    start: int
    body: Span
    catches: tuple[tuple[Span, Span], ...]
    last: Span | None
    end: int


@dataclass(frozen=True)
class LoopForm:
    """``names`` are the loop variables; only a ``for`` loop has them."""

    start: int
    condition: Span
    names: tuple[str, ...]
    keyword: str
    body: Span
    end: int


Form = IfForm | WhenForm | TryForm | LoopForm


def branch_end(lexed: KotlinSource, start: int, limit: int) -> int:
    if lexed.code.startswith("{", start):
        block = _braced(lexed, start, limit)
        return block[1] if block else limit
    return _unbraced_end(lexed, start, limit)


def _unbraced_end(lexed: KotlinSource, start: int, limit: int) -> int:
    code = lexed.code
    open_ifs = 0
    for position, token in top_tokens(lexed, start, limit):
        if token == "if":
            open_ifs += 1
        elif token == "else" and open_ifs and not _ARROW_RE.match(code, position + 4):
            open_ifs -= 1
        elif token in _BRANCH_ENDS or (
            token == "\n" and not continues(code, start, position, limit)
        ):
            return position
    return limit


def form_at(lexed: KotlinSource, start: int, limit: int) -> Form | None:
    """Read the control structure whose keyword starts at ``start``."""
    known_limit, form = lexed.forms.get(start, (-1, None))
    if form is not None and form.end <= limit <= known_limit:
        return form
    match = TOKEN_RE.match(lexed.code, start, limit)
    parser = _FORM_PARSERS.get(match.group(0)) if match else None
    form = parser(lexed, start, limit) if parser else None
    lexed.forms[start] = (limit, form)
    return form


def _branch(lexed: KotlinSource, start: int, limit: int) -> Span:
    start = skip_space(lexed.code, start)
    return trim(lexed.code, start, branch_end(lexed, start, limit))


def _parenthesized(lexed: KotlinSource, start: int, limit: int) -> Span | None:
    opening = skip_space(lexed.code, start)
    if not lexed.code.startswith("(", opening):
        return None
    closing = lexed.close_of(opening)
    if not opening < closing < limit:
        return None
    return opening + 1, closing


def _braced(lexed: KotlinSource, start: int, limit: int) -> Span | None:
    opening = skip_space(lexed.code, start)
    if not lexed.code.startswith("{", opening):
        return None
    closing = lexed.close_of(opening)
    if not opening < closing < limit:
        return None
    return opening, closing + 1


def _keyword_after(code: str, start: int, limit: int, word: str) -> int:
    """Offset just past ``word`` when it is the next token, else -1."""
    start = skip_space(code, start)
    match = TOKEN_RE.match(code, start, limit)
    if match and match.group(0) == word:
        return match.end()
    return -1


def _parse_if(lexed: KotlinSource, start: int, limit: int) -> IfForm | None:
    condition = _parenthesized(lexed, start + len("if"), limit)
    if condition is None:
        return None
    then = _branch(lexed, condition[1] + 1, limit)
    after = then[1]
    semicolon = _keyword_after(lexed.code, after, limit, ";")
    other_start = _keyword_after(
        lexed.code, after if semicolon == -1 else semicolon, limit, "else"
    )
    if other_start == -1:
        return IfForm(start, condition, then, None, after)
    chain_end = lexed.else_ends.get(start, -1)
    other = (skip_space(lexed.code, other_start), chain_end)
    if chain_end == -1 or chain_end > limit or lexed.code.startswith("{", other[0]):
        other = _branch(lexed, other_start, limit)
    lexed.else_ends[other[0]] = other[1]
    return IfForm(start, condition, then, other, other[1])


def _parse_when(lexed: KotlinSource, start: int, limit: int) -> WhenForm | None:
    subject = _parenthesized(lexed, start + len("when"), limit)
    after = subject[1] + 1 if subject else start + len("when")
    block = _braced(lexed, after, limit)
    if block is None:
        return None
    name = None
    if subject and (match := _WHEN_SUBJECT_RE.match(lexed.code, *subject)):
        name = match.group("name")
        subject = (match.end(), subject[1])
    entries = _when_entries(lexed, block[0] + 1, block[1] - 1)
    if entries is None:
        return None
    return WhenForm(start, subject, name, entries, block[1])


def _when_entries(
    lexed: KotlinSource, position: int, limit: int
) -> tuple[WhenEntry, ...] | None:
    code = lexed.code
    entries = []
    while True:
        while position < limit and (code[position].isspace() or code[position] == ";"):
            position += 1
        if position >= limit:
            return tuple(entries)
        arrow = next(
            (at for at, token in top_tokens(lexed, position, limit) if token == "->"),
            -1,
        )
        if arrow == -1:
            return None
        head = trim(code, position, arrow)
        body = _branch(lexed, arrow + len("->"), limit)
        entries.append(WhenEntry(head, code[slice(*head)] == "else", body))
        position = max(body[1], arrow + len("->"))


def _parse_try(lexed: KotlinSource, start: int, limit: int) -> TryForm | None:
    body = _braced(lexed, start + len("try"), limit)
    if body is None:
        return None
    end = body[1]
    catches = []
    while (after := _keyword_after(lexed.code, end, limit, "catch")) != -1:
        parameter = _parenthesized(lexed, after, limit)
        block = _braced(lexed, parameter[1] + 1, limit) if parameter else None
        if parameter is None or block is None:
            return None
        catches.append((parameter, block))
        end = block[1]
    after = _keyword_after(lexed.code, end, limit, "finally")
    last = _braced(lexed, after, limit) if after != -1 else None
    return TryForm(start, body, tuple(catches), last, last[1] if last else end)


def loop_names(code: str, header: Span) -> tuple[tuple[str, ...], Span]:
    """The variables of a ``for`` header and the expression they are taken from."""
    match = _LOOP_NAMES_RE.match(code, *header)
    if match is None:
        return (), header
    several = (match.group("several") or match.group("one")).split(",")
    names = [IDENT_RE.match(part.strip()) for part in several]
    found = tuple(name.group(0).strip("`") for name in names if name)
    return found, (match.end(), header[1])


def _parse_loop(lexed: KotlinSource, start: int, limit: int) -> LoopForm | None:
    keyword = "for" if lexed.code.startswith("for", start) else "while"
    condition = _parenthesized(lexed, start + len(keyword), limit)
    if condition is None:
        return None
    names: tuple[str, ...] = ()
    body = _branch(lexed, condition[1] + 1, limit)
    if keyword == "for":
        names, condition = loop_names(lexed.code, condition)
    return LoopForm(start, condition, names, keyword, body, body[1])


def _parse_do(lexed: KotlinSource, start: int, limit: int) -> LoopForm | None:
    body = _braced(lexed, start + len("do"), limit)
    if body is None:
        return None
    after = _keyword_after(lexed.code, body[1], limit, "while")
    condition = _parenthesized(lexed, after, limit) if after != -1 else None
    if condition is None:
        return None
    return LoopForm(start, condition, (), "do", body, condition[1] + 1)


_FORM_PARSERS = {
    "if": _parse_if,
    "when": _parse_when,
    "try": _parse_try,
    "for": _parse_loop,
    "while": _parse_loop,
    "do": _parse_do,
}
