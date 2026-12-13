"""Operands of C# expressions: literals, names, ``new``, lambdas, arguments."""

from __future__ import annotations

from .._lex import interpolated_literal
from .cursor import Cursor
from .nodes import Node, shifted
from .tokens import PAIRS, Token, TokenSource, Unparsed

_AFTER_GENERICS = frozenset(
    {"(", ")", "]", "}", ":", ";", ",", ".", "?", "==", "!=", "|", "^", "&&", "||", "["}
)
_LITERAL_KINDS = frozenset({"str", "num", "char"})
_LITERAL_WORDS = frozenset({"true", "false", "null"})
_COMPILE_TIME_CALLS = frozenset({"default", "nameof", "sizeof", "typeof"})
_UNSUPPORTED_WORDS = frozenset({"stackalloc", "ref", "delegate"})


class OperandParser(Cursor):
    def expression(self) -> Node:
        raise NotImplementedError

    def _primary(self) -> Node:
        if self._is_lambda():
            return self._lambda()
        kind = self._kind()
        if kind in _LITERAL_KINDS:
            token = self._take()
            return Node("literal", token.start, token.end, (), token.text)
        if kind == "interpolated":
            return self._interpolated()
        if kind == "id":
            return self._word()
        return self._bracketed()

    def _bracketed(self) -> Node:
        if self._text() == "(":
            return self._parenthesized()
        return self._elements("collection", self._take("[").start, "]")

    def _is_lambda(self) -> bool:
        ahead = 0
        while self._text(ahead) in {"async", "static"} and self._starts_operand(
            ahead + 1
        ):
            ahead += 1
        if self._text(ahead) == "(":
            close = self.source.closer(self.index + ahead)
            return self._text(close + 1 - self.index) == "=>"
        return self._kind(ahead) == "id" and self._text(ahead + 1) == "=>"

    def _lambda(self) -> Node:
        start = self._here()
        names = []
        while self._text() != "=>":
            token = self._take()
            if token.kind == "id" and self._text() in {",", ")", "=>"}:
                names.append(token.text)
        self._take("=>")
        if self._text() == "{":
            opening = self._here()
            self._skip_brackets()
            body = Node("block", opening, self._previous_end())
        else:
            body = self.expression()
        return Node("lambda", start, body.end, (body,), ",".join(names))

    def _interpolated(self) -> Node:
        token = self._take()
        literal = interpolated_literal(self.source.source, token.start)
        holes = tuple(self._hole(start, end) for start, end in literal[1])
        return Node("interpolated", token.start, token.end, holes, token.text)

    def _hole(self, start: int, end: int) -> Node:
        inner = TokenSource(self.source.source[start:end])
        parser = type(self)(inner, 0, _hole_expression_end(inner.tokens))
        parser.depth = self.depth
        node = parser.expression()
        if parser.index != parser.last:
            raise Unparsed
        return shifted(node, start)

    def _word(self) -> Node:
        text = self._text()
        if text in _UNSUPPORTED_WORDS or (text == "from" and self._kind(1) == "id"):
            raise Unparsed
        token = self._take()
        if text in _LITERAL_WORDS:
            return Node("literal", token.start, token.end, (), text)
        if text == "new":
            return self._creation(token.start)
        if text in _COMPILE_TIME_CALLS:
            if self._text() == "(":
                self._skip_brackets()
            return Node("constant", token.start, self._previous_end(), (), text)
        while self._text() == "::":
            self._take()
            text = f"{text}::{self._take().text}"
        self._skip_generics()
        return Node("name", token.start, self._previous_end(), (), text)

    def _skip_generics(self) -> None:
        if self._text() != "<":
            return
        end = self.source.generics_end(self.index, self.last)
        if end < 0:
            return
        follows = self.tokens[end].text if end < self.last else ")"
        if follows in _AFTER_GENERICS:
            self.index = end

    def _parenthesized(self) -> Node:
        start = self._take("(").start
        parts = [self._argument()]
        while self._text() == ",":
            self._take()
            parts.append(self._argument())
        end = self._take(")").end
        return Node("same" if len(parts) == 1 else "tuple", start, end, tuple(parts))

    def _elements(self, kind: str, start: int, closing: str) -> Node:
        """Comma-separated items up to ``closing``; the opener is consumed."""
        parts = []
        while self._text() != closing:
            parts.append(self._argument())
            if self._text() != closing:
                self._take(",")
        return Node(kind, start, self._take(closing).end, tuple(parts))

    def _argument(self) -> Node:
        start = self._here()
        if self._kind() == "id" and self._text(1) == ":":
            label = self._take().text
            self._take(":")
            value = self._argument()
            return Node("named", start, value.end, (value,), label)
        if self._text() in {"ref", "in", "out"}:
            return self._by_reference(start)
        return self.expression()

    def _by_reference(self, start: int) -> Node:
        mode = self._take().text
        type_end = self.source.type_end(self.index, self.last)
        if 0 <= type_end < self.last and self.tokens[type_end].kind == "id":
            self.index = type_end
            name = self._take().text
            return Node("declares", start, self._previous_end(), (), name)
        value = self.expression()
        return Node("reference", start, value.end, (value,), mode)

    def _creation(self, start: int) -> Node:
        first = self.index
        if self._text() == "[":
            self._skip_brackets()
            created = "[]"
        else:
            if self._kind() == "id":
                self.index = self._created_type()
            created = self._spelling(first)
        arguments = self._empty("arguments")
        if self._text() == "(":
            arguments = self._elements("arguments", self._take("(").start, ")")
        elif self._text() == "[":
            arguments = self._elements("arguments", self._take("[").start, "]")
            while self._text() == "[":
                self._skip_brackets()
            created += "[]"
        initializer = self._empty("initializer")
        if self._text() == "{":
            initializer = self._initializer()
        return Node(
            "new", start, self._previous_end(), (arguments, initializer), created
        )

    def _created_type(self) -> int:
        end = self._type()
        while self.tokens[end - 1].text == "?":
            end -= 1
        return end

    def initial_value(self) -> Node:
        return self._initializer() if self._text() == "{" else self.expression()

    def _initializer(self) -> Node:
        start = self._take("{").start
        parts = []
        while self._text() != "}":
            parts.append(self._initializer_item())
            if self._text() != "}":
                self._take(",")
        return Node("initializer", start, self._take("}").end, tuple(parts))

    def _initializer_item(self) -> Node:
        start = self._here()
        if self._text() == "[" and self._is_keyed():
            key = self._elements("key", self._take("[").start, "]")
            self._take("=")
            value = self.initial_value()
            return Node("pair", start, value.end, (*key.parts, value))
        if self._text() == "{":
            row = self._initializer()
            return Node("pair", row.start, row.end, row.parts)
        if self._kind() == "id" and self._text(1) == "=":
            name = self._take().text
            self._take("=")
            value = self.initial_value()
            return Node("property", start, value.end, (value,), name)
        return self.expression()

    def _is_keyed(self) -> bool:
        """``["a"] = value`` rather than a nested collection ``["a"]``."""
        close = self.source.closer(self.index)
        return self._text(close + 1 - self.index) == "="


def _hole_expression_end(tokens: list[Token]) -> int:
    """Tokens of ``{value,10:N2}`` before its alignment and format."""
    depth = 0
    for index, token in enumerate(tokens):
        if token.kind != "op":
            continue
        if token.text in PAIRS:
            depth += 1
        elif token.text in PAIRS.values():
            depth -= 1
        elif depth == 0 and token.text in {",", ":"}:
            return index
    return len(tokens)
