"""C# tokens with their brackets matched and type names recognised."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

from .._lex import _TOKEN_RE, _RawTokenMatch, interpolated_literal

_CODE_TOKEN_RE = re.compile(
    r"(?P<id>@?[A-Za-z_]\w*)"
    r"|(?P<num>0[xXbB][0-9A-Fa-f_]+[uUlL]*"
    r"|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?[fFdDmMuUlL]*)"
    r"|(?P<op>\?\?=|\?\?|<<=|=>|==|!=|<=|>=|&&|\|\||\+\+|--|->|::|\.\."
    r"|[-+*/%&|^]=|[-+*/%&|^!~<>=?:;,.(){}\[\]#])"
)
PAIRS = {"(": ")", "[": "]", "{": "}"}
_CLOSING = frozenset(PAIRS.values())
ASSIGN_OPERATORS = frozenset(
    {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", "??="}
)
PRIMITIVES = frozenset(
    """bool byte char decimal double dynamic float int long nint nuint object
    sbyte short string uint ulong ushort""".split()
)
# An escaped keyword (``@event``) keeps its ``@`` so it is never read as one.
KEYWORDS = frozenset(
    """abstract as base bool break byte case catch char checked class const
    continue decimal default delegate do double else enum event explicit extern
    false finally fixed float for foreach goto if implicit in int interface
    internal is lock long namespace new null object operator out override params
    private protected public readonly ref return sbyte sealed short sizeof
    stackalloc static string struct switch this throw true try typeof uint ulong
    unchecked unsafe ushort using virtual void volatile while""".split()
)


class Unparsed(Exception):
    """The code uses syntax the value model does not cover."""


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    start: int
    end: int


def tokenize(source: str) -> list[Token]:
    tokens: list[Token] = []
    cursor = 0
    for literal in _TOKEN_RE.finditer(source):
        tokens.extend(_code_tokens(source, cursor, literal.start()))
        cursor = literal.end()
        kind = _literal_kind(source, literal)
        if kind:
            tokens.append(Token(kind, literal.group(), literal.start(), cursor))
    tokens.extend(_code_tokens(source, cursor, len(source)))
    return tokens


def _literal_kind(source: str, literal) -> str:
    text = literal.group()
    if text.startswith("'"):
        return "char"
    if isinstance(literal, _RawTokenMatch):
        return "raw" if text.startswith("$") else "str"
    if interpolated_literal(source, literal.start()) is not None:
        return "interpolated"
    if text.startswith(('"', '@"')):
        return "str"
    return ""


def _code_tokens(source: str, start: int, end: int):
    for match in _CODE_TOKEN_RE.finditer(source, start, end):
        text = match.group()
        if text.startswith("@") and text[1:] not in KEYWORDS:
            text = text[1:]
        yield Token(match.lastgroup or "", text, match.start(), match.end())


def _bracket_pairs(tokens: list[Token]) -> dict[int, int]:
    """Closing index of each bracket; empty when the brackets do not match."""
    pairs: dict[int, int] = {}
    opened: list[int] = []
    for index, token in enumerate(tokens):
        if token.kind != "op":
            continue
        if token.text in PAIRS:
            opened.append(index)
        elif token.text in _CLOSING:
            if not opened or PAIRS[tokens[opened[-1]].text] != token.text:
                return {}
            pairs[opened.pop()] = index
    return pairs


class TokenSource:
    """The tokens of one body, found by source offset."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.tokens = tokenize(source)
        self._starts = [token.start for token in self.tokens]
        self.closers = _bracket_pairs(self.tokens)
        self._holes: dict[int, list[TokenSource]] = {}

    def holes(self, index: int) -> list[TokenSource]:
        """The code inside ``$"{...}"`` at ``index``."""
        if index not in self._holes:
            literal = interpolated_literal(self.source, self.tokens[index].start)
            spans = literal[1] if literal else ()
            self._holes[index] = [
                TokenSource(self.source[start:end]) for start, end in spans
            ]
        return self._holes[index]

    def span(self, start: int, end: int) -> tuple[int, int]:
        """Token indexes covering the offsets, without a closing semicolon."""
        first = bisect.bisect_left(self._starts, start)
        last = bisect.bisect_left(self._starts, end)
        while last > first and self.tokens[last - 1].text == ";":
            last -= 1
        return first, last

    def closer(self, index: int) -> int:
        """Index of the bracket closing the one at ``index``."""
        close = self.closers.get(index)
        if close is None:
            raise Unparsed
        return close

    def opener(self, close: int) -> int:
        """Index of the ``(`` closed at ``close``, or -1."""
        if self.tokens[close].text != ")":
            return -1
        for index in range(close - 1, -1, -1):
            if self.closers.get(index) == close:
                return index
        return -1

    def type_end(self, index: int, last: int) -> int:
        """Index after the type name that begins at ``index``, or -1."""
        index = self._name_end(index, last)
        while 0 <= index < last:
            text = self.tokens[index].text
            if text == "?":
                index += 1
            elif text == "[" and self._is_rank(index):
                index = self.closers[index] + 1
            else:
                break
        return index

    def _name_end(self, index: int, last: int) -> int:
        while index < last and self.tokens[index].kind == "id":
            index += 1
            if index < last and self.tokens[index].text == "<":
                index = self.generics_end(index, last)
                if index < 0:
                    return -1
            if index >= last or self.tokens[index].text not in {".", "::"}:
                return index
            index += 1
        return -1

    def _is_rank(self, index: int) -> bool:
        close = self.closers.get(index, -1)
        return close > 0 and all(
            token.text == "," for token in self.tokens[index + 1 : close]
        )

    def generics_end(self, index: int, last: int) -> int:
        """Index after the ``<...>`` type arguments at ``index``, or -1."""
        index += 1
        while index < last:
            index = self.type_end(index, last)
            if index < 0 or index >= last:
                return -1
            if self.tokens[index].text == ">":
                return index + 1
            if self.tokens[index].text != ",":
                return -1
            index += 1
        return -1
