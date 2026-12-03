"""Source tokens with positions for the non-Python duplication families."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

_HASH_COMMENTS = {"php", "python", "ruby", "shell"}
_SLASH_COMMENTS = {
    "cpp",
    "csharp",
    "dart",
    "ecmascript",
    "go",
    "java",
    "kotlin",
    "php",
    "rust",
    "swift",
}
_BLOCK_COMMENTS = _SLASH_COMMENTS | {"sql"}
_NESTED_COMMENTS = {"kotlin", "rust", "sql", "swift"}
_TRIPLE_QUOTE = {"csharp", "dart", "java", "kotlin", "swift"}

_BASIC_TOKEN = re.compile(
    r"(?P<space>\s+)"
    r"|(?P<number>(?:0[xXbBoO][0-9a-fA-F_]+|[0-9][0-9_]*(?:\.[0-9_]+)?"
    r"(?:[eE][+-]?[0-9_]+)?))"
    r"|(?P<name>[^\W\d]\w*)"
    r"|(?P<symbol>===|!==|\.\.\.|==|!=|<=|>=|&&|\|\||->|=>|::|<<|>>|\+=|-=|\*=|/=|:=)"
)
_RUST_RAW = re.compile(r'(?:br|cr|r)(#{0,255})"')
_CPP_RAW = re.compile(r'(?:u8|u|U|L)?R"([^()\\\s]{0,16})\(')
_SQL_DOLLAR = re.compile(r"\$(?:[^\W\d]\w*)?\$")
_COMMENT_DELIMITER = re.compile(r"/\*|\*/")
_DOUBLED_ESCAPE = "doubled"


@dataclass(frozen=True)
class Lexeme:
    text: str
    kind: str
    line: int
    end_line: int


@dataclass(frozen=True)
class _Quote:
    body: int
    closing: str
    escape: str = ""


def _block_comment_end(source: str, start: int, *, nested: bool) -> int:
    if not nested:
        end = source.find("*/", start + 2)
        return len(source) if end < 0 else end + 2
    depth = 1
    for delimiter in _COMMENT_DELIMITER.finditer(source, start + 2):
        depth += 1 if delimiter[0] == "/*" else -1
        if not depth:
            return delimiter.end()
    return len(source)


def _line_end(source: str, start: int) -> int:
    end = source.find("\n", start)
    return len(source) if end < 0 else end


def _comment_end(source: str, start: int, family: str) -> int | None:
    prefix = source[start : start + 2]
    if prefix == "/*" and family in _BLOCK_COMMENTS:
        return _block_comment_end(source, start, nested=family in _NESTED_COMMENTS)
    if prefix == "//" and family in _SLASH_COMMENTS:
        return _line_end(source, start)
    if prefix == "--" and family == "sql":
        return _line_end(source, start)
    if _is_hash_comment(source, start, family):
        return _line_end(source, start)
    return None


def _is_hash_comment(source: str, start: int, family: str) -> bool:
    if source[start] != "#" or family not in _HASH_COMMENTS:
        return False
    if family == "php":
        return not source.startswith("#[", start)
    if family == "shell" and start:
        return source[start - 1].isspace() or source[start - 1] in ";|&()"
    return True


def _raw_quote(source: str, start: int, family: str) -> _Quote | None:
    ch = source[start]
    if family == "rust" and ch in "rbc" and (match := _RUST_RAW.match(source, start)):
        return _Quote(match.end(), '"' + match[1])
    if family == "cpp" and ch in "RuUL" and (match := _CPP_RAW.match(source, start)):
        return _Quote(match.end(), ")" + match[1] + '"')
    return None


def _special_quote(source: str, start: int, family: str) -> _Quote | None:
    if family == "sql" and source[start] == "$" and (match := _SQL_DOLLAR.match(source, start)):
        return _Quote(match.end(), match[0])
    if family == "csharp" and source.startswith('@"', start):
        return _Quote(start + 2, '"', _DOUBLED_ESCAPE)
    return _raw_quote(source, start, family)


def _is_rust_lifetime(source: str, start: int, family: str) -> bool:
    if family != "rust" or source[start] != "'":
        return False
    match = _BASIC_TOKEN.match(source, start + 1)
    return (
        match is not None
        and match.lastgroup == "name"
        and source[match.end() : match.end() + 1] != "'"
    )


def _ordinary_quote(source: str, start: int, family: str) -> _Quote | None:
    ch = source[start]
    if ch not in "\"'`" or _is_rust_lifetime(source, start, family):
        return None
    if family in _TRIPLE_QUOTE and source.startswith(ch * 3, start):
        return _Quote(start + 3, ch * 3)
    if family == "sql":
        return _Quote(start + 1, ch, _DOUBLED_ESCAPE)
    if family == "go" and ch == "`" or family == "shell" and ch == "'":
        return _Quote(start + 1, ch)
    return _Quote(start + 1, ch, "backslash")


def _quote_end(source: str, quote: _Quote) -> int:
    pos = quote.body
    while pos < len(source):
        if source.startswith(quote.closing, pos):
            end = pos + len(quote.closing)
            if quote.escape != _DOUBLED_ESCAPE or not source.startswith(
                quote.closing, end
            ):
                return end
            pos = end + len(quote.closing)
        elif quote.escape == "backslash" and source[pos] == "\\":
            pos += 2
        else:
            pos += 1
    return len(source)


def _consume_identifier(source: str, pos: int) -> int:
    while pos < len(source):
        ch = source[pos]
        if (
            ch != "_"
            and not ch.isalnum()
            and not unicodedata.category(ch).startswith("M")
        ):
            break
        pos += 1
    return pos


def _next_token(source: str, start: int, family: str) -> tuple[int, str]:
    comment = _comment_end(source, start, family)
    if comment is not None:
        return comment, "skip"
    quote = _special_quote(source, start, family) or _ordinary_quote(
        source, start, family
    )
    if quote:
        return _quote_end(source, quote), "str"
    match = _BASIC_TOKEN.match(source, start)
    if match is None:
        return start + 1, "symbol"
    kind = match.lastgroup or "symbol"
    end = match.end()
    if kind == "name":
        end = _consume_identifier(source, end)
    return end, kind


def lex_source(source: str, family: str) -> list[Lexeme]:
    """Read literals and comments together so neither changes the other's boundaries."""
    tokens = []
    start = 0
    line = 1
    while start < len(source):
        end, kind = _next_token(source, start, family)
        end_line = line + source.count("\n", start, end)
        if kind not in {"space", "skip"}:
            tokens.append(Lexeme(source[start:end], kind, line, end_line))
        start, line = end, end_line
    return tokens
