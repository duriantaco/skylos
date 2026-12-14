"""C# text helpers and the statement tree shared by the security analyses."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

from ._lex import (
    _TOKEN_RE,
    _RawTokenMatch,
    interpolated_literal,
    mask_comments_and_strings,
    matching_brace,
)

_EXPRESSION_HEAD_WORDS = frozenset(
    {
        "new",
        "switch",
        "with",
        "is",
        "return",
        "throw",
        "await",
        "yield",
        "delegate",
        "stackalloc",
    }
)
_LOOP_WORDS = frozenset({"for", "foreach", "while"})
_WRAPPER_WORDS = frozenset({"using", "lock", "fixed"})
_BLOCK_WORDS = frozenset({"checked", "unchecked", "unsafe"})
_WORD_RE = re.compile(r"[A-Za-z_]\w*")
_GOTO_RE = re.compile(r"\bgoto\b")
_DIRECTIVE_RE = re.compile(r"#[^\n]*")
_STRUCTURE_RE = re.compile(r"[()\[\]{};=]|[A-Za-z_]\w*")
_ROUND_OR_SQUARE_RE = re.compile(r"[()\[\]]")
_OPENERS = frozenset({"(", "[", "{"})
_STATEMENT_ENDS = frozenset({";", ")", "]", "}"})
_AWAITED_BLOCK_RE = re.compile(r"\s*(foreach|using)\s*(?=\()")


@dataclass
class _Statement:
    kind: str
    start: int
    end: int
    parts: list[_Statement | None] = field(default_factory=list)


def _always_exits(statement: _Statement) -> bool:
    parts = statement.parts
    if statement.kind == "block":
        return any(_always_exits(child) for child in parts)
    if statement.kind == "if":
        return None not in parts and all(_always_exits(branch) for branch in parts)
    if statement.kind == "wrapper":
        return _always_exits(parts[0])
    if statement.kind == "try":
        block, _, *handlers = parts
        return all(_always_exits(part) for part in (block, *handlers))
    return statement.kind == "exit"


def _parse_block(masked: str, start: int, end: int) -> list[_Statement]:
    return _StatementParser(masked).block(start, end)


def _parse_statement(masked: str, index: int, limit: int) -> _Statement | None:
    """One C# statement of masked code: blocks, if/else, loops, using/lock,
    try/catch/finally, switch sections and return/throw are structured; any
    other statement ends at its top-level semicolon."""
    return _StatementParser(masked).statement(index, limit)


class _StatementParser:
    """Every method takes the offset of the statement, the offset after its
    first word and the end of the block around it."""

    def __init__(self, masked: str) -> None:
        self._masked = masked
        self._by_word = {
            "if": self._if,
            "switch": self._switch,
            "do": self._do,
            "try": self._try,
            "case": self._label,
            "default": self._label,
            **dict.fromkeys(_LOOP_WORDS | _WRAPPER_WORDS, self._headed),
            **dict.fromkeys(_BLOCK_WORDS, self._marked_block),
        }

    def block(self, start: int, end: int) -> list[_Statement]:
        statements: list[_Statement] = []
        index = start
        while True:
            statement = self.statement(index, end)
            if statement is None:
                return statements
            statements.append(statement)
            index = max(statement.end, index + 1)

    def statement(self, index: int, limit: int) -> _Statement | None:
        index = self._skip_space(index, limit)
        if index >= limit:
            return None
        if self._masked[index] == "{":
            return self._braces(index, limit)
        word, after = _leading_word(self._masked, index, limit)
        parse = self._by_word.get(word)
        found = parse(index, after, limit) if parse else None
        return found or self._simple(index, word, limit)

    def _skip_space(self, index: int, limit: int) -> int:
        """Offset of the next code after spaces and ``#`` directive lines."""
        while index < limit:
            directive = _DIRECTIVE_RE.match(self._masked, index, limit)
            if directive and not self._line_before(index).strip():
                index = directive.end()
            elif self._masked[index].isspace():
                index += 1
            else:
                break
        return index

    def _line_before(self, index: int) -> str:
        return self._masked[self._masked.rfind("\n", 0, index) + 1 : index]

    def _next_is(self, char: str, index: int, limit: int) -> int:
        """Offset of ``char`` if it comes next, or -1."""
        index = self._skip_space(index, limit)
        return index if self._masked.startswith(char, index, limit) else -1

    def _next_word(self, index: int, limit: int) -> tuple[str, int]:
        word = _WORD_RE.match(self._masked, self._skip_space(index, limit), limit)
        return (word.group(), word.end()) if word else ("", index)

    def _braces(self, index: int, limit: int) -> _Statement:
        close = matching_brace(self._masked, index)
        if not 0 <= close < limit:
            return _Statement("simple", index, limit)
        return _Statement("block", index, close + 1, self.block(index + 1, close))

    def _simple(self, index: int, word: str, limit: int) -> _Statement:
        end, declaration = _simple_statement_end(self._masked, index, limit)
        if word in {"return", "throw"}:
            return _Statement("exit", index, end)
        return _Statement("decl" if declaration else "simple", index, end)

    def _header_end(self, after: int, limit: int) -> int:
        """Offset after the ``(...)`` that follows a keyword, or -1."""
        paren = self._next_is("(", after, limit)
        close = _matching_paren(self._masked, paren) if paren >= 0 else -1
        return close + 1 if 0 <= close < limit else -1

    def _headed(self, index: int, after: int, limit: int) -> _Statement | None:
        start = self._header_end(after, limit)
        body = self.statement(start, limit) if start >= 0 else None
        if body is None:
            return None
        looping = _leading_word(self._masked, index, limit)[0] in _LOOP_WORDS
        return _Statement("loop" if looping else "wrapper", index, body.end, [body])

    def _if(self, index: int, after: int, limit: int) -> _Statement | None:
        start = self._header_end(after, limit)
        body = self.statement(start, limit) if start >= 0 else None
        if body is None:
            return None
        word, after_else = self._next_word(body.end, limit)
        otherwise = self.statement(after_else, limit) if word == "else" else None
        end = body.end if otherwise is None else otherwise.end
        return _Statement("if", index, end, [body, otherwise])

    def _switch(self, index: int, after: int, limit: int) -> _Statement | None:
        start = self._header_end(after, limit)
        brace = self._next_is("{", start, limit) if start >= 0 else -1
        close = matching_brace(self._masked, brace) if brace >= 0 else -1
        if not 0 <= close < limit:
            return None
        return _Statement("switch", index, close + 1, self.block(brace + 1, close))

    def _do(self, index: int, after: int, limit: int) -> _Statement | None:
        body = self.statement(after, limit)
        if body is None:
            return None
        end, _ = _simple_statement_end(self._masked, body.end, limit)
        return _Statement("loop", index, end, [body])

    def _marked_block(self, index: int, after: int, limit: int) -> _Statement | None:
        """``checked { ... }``, not ``checked(a + b)``."""
        brace = self._next_is("{", after, limit)
        if brace < 0:
            return None
        body = self._braces(brace, limit)
        return _Statement("wrapper", index, body.end, [body])

    def _label(self, index: int, after: int, limit: int) -> _Statement | None:
        is_case = self._masked.startswith("case", index)
        if not is_case and self._next_is(":", after, limit) < 0:
            return None
        colon = _label_colon(self._masked, after, limit)
        return _Statement("label", index, colon + 1) if colon >= 0 else None

    def _try(self, index: int, after: int, limit: int) -> _Statement | None:
        block = self.statement(after, limit)
        if block is None or block.kind != "block":
            return None
        handlers: list[_Statement | None] = []
        final = None
        cursor = block.end
        word, position = self._next_word(cursor, limit)
        while word == "catch":
            handler = self._handler(position, limit)
            if handler is None or handler.kind != "block":
                break
            handlers.append(handler)
            cursor = handler.end
            word, position = self._next_word(cursor, limit)
        if word == "finally":
            final = self.statement(position, limit)
            cursor = cursor if final is None else final.end
        return _Statement("try", index, cursor, [block, final, *handlers])

    def _handler(self, index: int, limit: int) -> _Statement | None:
        """Block after ``catch``, ``catch (E e)`` and ``when (...)``."""
        index = max(index, self._header_end(index, limit))
        word, after = self._next_word(index, limit)
        if word == "when":
            index = max(after, self._header_end(after, limit))
        return self.statement(index, limit)


def _leading_word(masked: str, index: int, limit: int) -> tuple[str, int]:
    """First word of a statement; ``await foreach (...)`` is a ``foreach``."""
    word = _WORD_RE.match(masked, index, limit)
    if word is None:
        return "", index
    if word.group() == "await":
        following = _AWAITED_BLOCK_RE.match(masked, word.end(), limit)
        if following is not None:
            return following.group(1), following.end(1)
    return word.group(), word.end()


def _label_colon(masked: str, start: int, limit: int) -> int:
    depth = 0
    for index in range(start, limit):
        char = masked[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif depth == 0 and char == ";":
            return -1
        elif (
            depth == 0
            and char == ":"
            and masked[index + 1 : index + 2] != ":"
            and masked[index - 1 : index] != ":"
        ):
            return index
    return -1


def _simple_statement_end(masked: str, index: int, limit: int) -> tuple[int, bool]:
    """End of a statement at its top-level semicolon, and whether it is a
    declaration (local function, type, accessor) that ends at its brace."""
    expression = False
    while match := _STRUCTURE_RE.search(masked, index, limit):
        text, index = match.group(), match.end()
        if text in _STATEMENT_ENDS:
            return index if text == ";" else match.start(), False
        if text not in _OPENERS:
            expression |= text == "=" or _heads_expression(masked, match)
            continue
        index = _closing(masked, match.start(), limit) + 1
        if index == 0:
            break
        if text == "{" and not expression:
            return index, True
    return limit, False


def _heads_expression(masked: str, word: re.Match[str]) -> bool:
    escaped = masked.startswith("@", word.start() - 1) if word.start() else False
    return word.group() in _EXPRESSION_HEAD_WORDS and not escaped


def _closing(masked: str, opening: int, limit: int) -> int:
    """Offset of the bracket that closes the one at ``opening``, or -1."""
    if masked[opening] == "{":
        close = matching_brace(masked, opening)
        return close if close < limit else -1
    depth = 0
    for match in _ROUND_OR_SQUARE_RE.finditer(masked, opening, limit):
        depth += 1 if match.group() in "([" else -1
        if depth == 0:
            return match.start()
    return -1


def _matching_paren(code: str, open_paren: int, pair: str = "()") -> int:
    depth = 0
    for index in range(open_paren, len(code)):
        if code[index] == pair[0]:
            depth += 1
        elif code[index] == pair[1]:
            depth -= 1
            if depth == 0:
                return index
    return -1


def _matching_open(masked: str, close: int) -> int:
    depth = 0
    for index in range(close, -1, -1):
        char = masked[index]
        if char in ")]":
            depth += 1
        elif char in "([":
            depth -= 1
            if depth == 0:
                return index
    return -1


@lru_cache(maxsize=8192)
def _masked_code(expr: str) -> str:
    """Mask literals, retaining only expressions inside interpolated strings."""
    chars = list(mask_comments_and_strings(expr))
    for token in _TOKEN_RE.finditer(expr):
        if isinstance(token, _RawTokenMatch):
            continue
        literal = interpolated_literal(expr, token.start())
        if literal is None:
            continue
        for start, end in literal[1]:
            chars[start:end] = _masked_code(expr[start:end])
    return "".join(chars)
