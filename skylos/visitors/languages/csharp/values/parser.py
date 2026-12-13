"""A small C# expression parser for the value model.

It covers the expressions that decide where a value comes from. Anything else
(LINQ query syntax, ranges, pointers, ``with``) raises ``Unparsed`` so the
caller can treat the whole statement as unknown.
"""

from __future__ import annotations

import re

from .nodes import Node
from .operands import OperandParser
from .tokens import ASSIGN_OPERATORS, PRIMITIVES, TokenSource, Unparsed

_PRECEDENCE = {
    "||": 2,
    "&&": 3,
    "|": 4,
    "^": 5,
    "&": 6,
    "==": 7,
    "!=": 7,
    "<": 8,
    ">": 8,
    "<=": 8,
    ">=": 8,
    "is": 8,
    "as": 8,
    "+": 10,
    "-": 10,
    "*": 11,
    "/": 11,
    "%": 11,
}
_PREFIX_OPERATORS = frozenset({"!", "-", "+", "~", "++", "--"})
_PATTERN_ENDS = frozenset(
    {"&&", "||", "?", ":", ",", ")", "]", "}", ";", "=>", "==", "!=", "??", "="}
)
_ARGUMENT_LISTS = {"(": ("call", ")"), "[": ("index", "]")}
_SUFFIX_KINDS = {"!": "same", "++": "unary", "--": "unary"}
_PATTERN_WORDS = frozenset({"or", "when"})
_CONSTANT_RE = re.compile(r"str|num|char|- num|id(?: \. id)*")
# Deeper code is generated; the parser needs about ten frames per level.
_MAX_DEPTH = 40


class Parser(OperandParser):
    def expression(self) -> Node:
        self.depth += 1
        if self.depth > _MAX_DEPTH:
            raise Unparsed
        node = self._conditional()
        if self._text() in ASSIGN_OPERATORS:
            operator = self._take().text
            value = self.expression()
            node = Node("assign", node.start, value.end, (node, value), operator)
        self.depth -= 1
        return node

    def _conditional(self) -> Node:
        condition = self._fallback()
        if self._text() != "?":
            return condition
        self._take("?")
        chosen = self.expression()
        self._take(":")
        other = self.expression()
        return Node("ternary", condition.start, other.end, (condition, chosen, other))

    def _fallback(self) -> Node:
        options = [self._binary(2)]
        while self._text() == "??":
            self._take()
            options.append(self._binary(2))
        if len(options) == 1:
            return options[0]
        return Node("fallback", options[0].start, options[-1].end, tuple(options))

    def _binary(self, lowest: int) -> Node:
        left = self._unary()
        while True:
            operator, level, width = self._operator()
            if level < lowest:
                return left
            self.index += width
            if operator == "is":
                pattern = self.pattern(self._at_depth(self.last, _PATTERN_ENDS))
                left = Node("is", left.start, pattern.end, (left, pattern))
            elif operator == "as":
                left = self._conversion(left)
            else:
                left = _joined(operator, left, self._binary(level + 1))

    def _operator(self) -> tuple[str, int, int]:
        text = self._text()
        if text in {"<", ">"} and self._text(1) == text and self._touches_next():
            return text * 2, 9, 2
        return text, _PRECEDENCE.get(text, 0), 1

    def _conversion(self, value: Node) -> Node:
        first = self.index
        self.index = self._type()
        return Node(
            "cast", value.start, self._previous_end(), (value,), self._spelling(first)
        )

    def _unary(self) -> Node:
        start, text = self._here(), self._text()
        if text in _PREFIX_OPERATORS:
            self._take()
            value = self._operand()
            return Node("unary", start, value.end, (value,), text)
        if text == "await" and self._starts_operand(1):
            self._take()
            value = self._operand()
            return Node("same", start, value.end, (value,))
        if text == "throw":
            self._take()
            value = self.expression()
            return Node("throw", start, value.end, (value,))
        if text == "(" and self._is_cast():
            return self._cast()
        return self._postfix(self._primary())

    def _cast(self) -> Node:
        start = self._take("(").start
        first = self.index
        self.index = self._type()
        target = self._spelling(first)
        self._take(")")
        value = self._operand()
        return Node("cast", start, value.end, (value,), target)

    def _operand(self) -> Node:
        self.depth += 1
        if self.depth > _MAX_DEPTH:
            raise Unparsed
        value = self._unary()
        self.depth -= 1
        return value

    def _is_cast(self) -> bool:
        close = self.source.closer(self.index)
        if self.source.type_end(self.index + 1, close) != close:
            return False
        ahead = close + 1 - self.index
        if self._text(1) in PRIMITIVES:
            return self._starts_operand(ahead) or self._text(ahead) in {"-", "+"}
        if self._text(ahead) == "(" and self._text(1)[:1].islower():
            # ``(handler)(value)`` calls a delegate.
            raise Unparsed
        return self._starts_operand(ahead + (self._text(ahead) == "!"))

    def _postfix(self, node: Node) -> Node:
        while True:
            following = self._suffix(node)
            if following is None:
                return node
            node = following

    def _suffix(self, node: Node) -> Node | None:
        if self._text() == "?" and self._text(1) in {".", "["} and self._touches_next():
            self._take()
        text = self._text()
        if text == ".":
            return self._member(node)
        if text in _ARGUMENT_LISTS:
            return self._arguments(*_ARGUMENT_LISTS[text], node)
        if text in _SUFFIX_KINDS:
            end = self._take().end
            return Node(_SUFFIX_KINDS[text], node.start, end, (node,), text)
        if text == "switch" and self._text(1) == "{":
            return self._switch(node)
        if text in {"with", "->", ".."}:
            raise Unparsed
        return None

    def _member(self, target: Node) -> Node:
        self._take(".")
        name = self._take()
        if name.kind != "id":
            raise Unparsed
        self._skip_generics()
        return Node("member", target.start, self._previous_end(), (target,), name.text)

    def _arguments(self, kind: str, closing: str, target: Node) -> Node:
        self._take()
        listed = self._elements("arguments", target.start, closing)
        return Node(kind, target.start, listed.end, (target, *listed.parts))

    def _switch(self, subject: Node) -> Node:
        self._take("switch")
        close = self.source.closer(self.index)
        self._take("{")
        arms = []
        while self.index < close:
            arms.append(self._arm(close))
            if self.index < close:
                self._take(",")
        end = self._take("}").end
        return Node("switch", subject.start, end, (subject, *arms))

    def _arm(self, close: int) -> Node:
        pattern = self.pattern(self._at_depth(close, frozenset({"=>"})))
        self._take("=>")
        result = self.expression()
        return Node("arm", pattern.start, result.end, (pattern, result))

    def pattern(self, last: int) -> Node:
        """``parts`` holds the constants of ``"a" or "b"``; ``text`` is "not"
        for a negated one, "any" for a discard and "other" for the rest."""
        first = self.index
        if first >= last:
            raise Unparsed
        start, end = self.tokens[first].start, self.tokens[last - 1].end
        self.index = last
        negated = self.tokens[first].text == "not"
        pieces = self._alternatives(first + negated, last)
        if pieces == [(first, first + 1)] and self.tokens[first].text == "_":
            return Node("pattern", start, end, (), "any")
        constants = [self._constant(*piece) for piece in pieces]
        if None in constants or (negated and len(constants) > 1):
            return Node("pattern", start, end, (), "other")
        return Node("pattern", start, end, tuple(constants), "not" if negated else "is")

    def _alternatives(self, first: int, last: int) -> list[tuple[int, int]]:
        """Token ranges of ``"a" or "b"`` before its ``when`` condition."""
        pieces = []
        for index in range(first, last):
            token = self.tokens[index]
            if token.kind != "id" or token.text not in _PATTERN_WORDS:
                continue
            pieces.append((first, index))
            first = index + 1
            if token.text == "when":
                return pieces
        return [*pieces, (first, last)]

    def _constant(self, first: int, last: int) -> Node | None:
        """A literal or a dotted name; a declaration or a test is neither."""
        shape = " ".join(
            token.text if token.text in {".", "-"} else token.kind
            for token in self.tokens[first:last]
        )
        if not _CONSTANT_RE.fullmatch(shape):
            return None
        return Parser(self.source, first, last).expression()


def _joined(operator: str, left: Node, right: Node) -> Node:
    """Keep ``a + b + c`` flat so long concatenations do not nest deeply."""
    parts = (left,)
    if left.kind == "binary" and left.text == operator:
        parts = left.parts
    return Node("binary", left.start, right.end, (*parts, right), operator)


class Expressions(TokenSource):
    """Parses expressions of one body by their source offsets."""

    def parse_tokens(self, first: int, last: int) -> Node | None:
        if first >= last:
            return None
        parser = Parser(self, first, last)
        try:
            node = parser.expression()
        except Unparsed:
            return None
        return node if parser.index == last else None

    def pattern(self, first: int, last: int) -> Node | None:
        try:
            return Parser(self, first, last).pattern(last)
        except Unparsed:
            return None

    def initial_value(self, first: int, last: int) -> tuple[Node | None, int]:
        """The value a variable starts with, and the index after it."""
        parser = Parser(self, first, last)
        try:
            return parser.initial_value(), parser.index
        except Unparsed:
            return None, last
