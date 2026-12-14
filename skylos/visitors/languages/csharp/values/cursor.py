"""Reading position of the expression parser inside a range of tokens."""

from __future__ import annotations

from .nodes import Node
from .tokens import PAIRS, Token, TokenSource, Unparsed

_NOT_AN_OPERAND = frozenset({"is", "as", "switch", "with", "and", "or", "when"})


class Cursor:
    def __init__(self, source: TokenSource, first: int, last: int) -> None:
        self.source = source
        self.tokens = source.tokens
        self.index = first
        self.last = last
        self.depth = 0

    def _text(self, ahead: int = 0) -> str:
        """Operator or word ``ahead`` tokens from here; "" for a literal."""
        index = self.index + ahead
        if index >= self.last:
            return ""
        token = self.tokens[index]
        return token.text if token.kind in {"op", "id"} else ""

    def _kind(self, ahead: int = 0) -> str:
        index = self.index + ahead
        return self.tokens[index].kind if index < self.last else ""

    def _take(self, text: str = "") -> Token:
        if self.index >= self.last or (text and self._text() != text):
            raise Unparsed
        token = self.tokens[self.index]
        self.index += 1
        return token

    def _here(self) -> int:
        """Source offset of the next token."""
        return self.tokens[self.index].start if self.index < self.last else 0

    def _previous_end(self) -> int:
        return self.tokens[self.index - 1].end

    def _empty(self, kind: str) -> Node:
        return Node(kind, self._previous_end(), self._previous_end())

    def _touches_next(self) -> bool:
        return self.tokens[self.index].end == self.tokens[self.index + 1].start

    def _spelling(self, first: int) -> str:
        return "".join(token.text for token in self.tokens[first : self.index])

    def _type(self) -> int:
        end = self.source.type_end(self.index, self.last)
        if end < 0:
            raise Unparsed
        return end

    def _skip_brackets(self) -> None:
        self.index = self.source.closer(self.index) + 1

    def _starts_operand(self, ahead: int) -> bool:
        kind = self._kind(ahead)
        if kind == "op":
            return self._text(ahead) in {"(", "!", "~"}
        return bool(kind) and self._text(ahead) not in _NOT_AN_OPERAND

    def _at_depth(self, last: int, wanted: frozenset[str]) -> int:
        """Index of the first wanted token outside nested brackets."""
        index = self.index
        while index < last:
            token = self.tokens[index]
            if token.kind in {"op", "id"} and token.text in wanted:
                return index
            if token.kind == "op" and token.text in PAIRS:
                index = self.source.closer(index)
            index += 1
        return last
