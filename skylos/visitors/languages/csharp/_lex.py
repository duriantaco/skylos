from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterator


def _nested_generic_arguments(depth: int) -> str:
    inner = r"[^<>;{}=]*"
    pattern = rf"<{inner}>"
    for _ in range(depth):
        pattern = rf"<{inner}(?:{pattern}{inner})*>"
    return pattern


GENERIC_ARGUMENTS = _nested_generic_arguments(3)
# Words that start or join statements, patterns and queries: ``or Circle;`` and
# ``select total;`` declare nothing.
_NOT_A_TYPE = (
    r"(?!(?:and|as|ascending|await|break|by|case|continue|default|descending|do|else|"
    r"equals|fixed|for|foreach|from|goto|group|if|in|into|is|join|let|lock|new|not|on|"
    r"or|orderby|out|return|select|switch|throw|using|when|where|while|yield)\b)"
)
# ``Dictionary<string, List<int>>[]?`` or ``(int left, int right)``.
TYPE_NAME = (
    _NOT_A_TYPE
    + rf"(?:\([^;{{}}()]+\)|[A-Za-z_]\w*(?:{GENERIC_ARGUMENTS})?"
    + rf"(?:(?:\.|::)[A-Za-z_]\w*(?:{GENERIC_ARGUMENTS})?)*)"
    + r"(?:\?|\*|\[[,\s]*\])*"
)


_METHOD_RE = re.compile(
    r"(?m)(?:^|(?<=[;{}]))\s*(?P<attrs>(?:\[[^\]\n]+\]\s*)*)"
    r"(?P<mods>(?:(?:public|private|protected|internal|static|async|virtual|override|sealed|abstract|extern|partial|unsafe|new)\s+)*)"
    r"(?P<rtype>(?:[A-Za-z_][\w.<>\[\],?]*\s+)+)"
    r"(?P<name>[A-Za-z_]\w*)\s*(?:<[^;{}()]+>)?\s*"
    r"\((?P<params>(?:[^;{}()]|\([^;{}()]*\))*)\)\s*"
    r"(?:where\s+[^{=>]+)?(?P<opener>\{|=>)"
)

_PLAIN_TOKEN_RE = re.compile(
    r"""
    //[^\n]*
    |/\*.*?\*/
    |(?:\$@|@\$|@)"(?:""|[^"])*"
    |\$?"(?:\\.|[^"\\\n])*"
    |'(?:\\.|[^'\\\n])*'
    |^[ \t]*\#[ \t]*(?:region|endregion|error|warning|pragma|line)\b[^\n]*
    """,
    re.DOTALL | re.VERBOSE | re.MULTILINE,
)
_RAW_START_RE = re.compile(r'(?<!\$)(?P<dollars>\$*)(?P<quotes>"{3,})')
_INTERPOLATED_OPENER_RE = re.compile(r'(?:\$@|@\$)"|\$"(?!"")')
_REGULAR_TEXT_RE = re.compile(r'(?:\\.|\{\{|[^"\\{\n])*')
_VERBATIM_TEXT_RE = re.compile(r'(?:""|\{\{|[^"{])*')
_MAX_RAW_NESTING = 32
_DEPTH_STEPS = {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}
# ``@event`` is the name ``event``.
_VERBATIM_NAME_RE = re.compile(r"(?<!\w)@(?=[A-Za-z_])")


@dataclass(frozen=True)
class _ScannedToken:
    source: str
    begin: int
    finish: int

    def group(self) -> str:
        return self.source[self.begin : self.finish]

    def start(self) -> int:
        return self.begin

    def end(self) -> int:
        return self.finish


class _RawTokenMatch(_ScannedToken):
    """A raw string literal, whose interpolation holes are never recovered."""


_TokenMatch = re.Match[str] | _ScannedToken


class _CSharpTokenPattern:
    """Find comments and strings, including variable-width raw literals.

    ``danger`` uses ``finditer`` to recover ordinary interpolation holes. Raw
    literals must be yielded as *one* token so their text cannot be recovered
    accidentally as code when they contain nested string literals.
    """

    def finditer(self, source: str) -> Iterator[_TokenMatch]:
        position = 0
        raw = _RAW_START_RE.search(source, position)
        while position < len(source):
            plain = _PLAIN_TOKEN_RE.search(source, position)
            if raw is not None and raw.start() < position:
                raw = _RAW_START_RE.search(source, position)
            if raw is not None and (plain is None or raw.start() <= plain.start()):
                end = _raw_literal_end(source, raw)
                yield _RawTokenMatch(source, raw.start(), end)
                position = end
            elif plain is not None:
                token = _whole_token(source, plain)
                yield token
                position = token.end()
            else:
                break


_TOKEN_RE = _CSharpTokenPattern()


def _raw_literal_end(source: str, opener: re.Match[str], nesting: int = 0) -> int:
    """Find the matching delimiter, skipping C# expressions inside raw holes."""
    if nesting >= _MAX_RAW_NESTING:
        return len(source)

    delimiter = opener.group("quotes")
    dollars = len(opener.group("dollars"))
    if not dollars:
        end = source.find(delimiter, opener.end())
        if end >= 0:
            return end + len(delimiter)
    else:
        index = opener.end()
        while index < len(source):
            if source.startswith(delimiter, index):
                return index + len(delimiter)
            if source[index] == "{" and source.startswith("{" * dollars, index):
                index = _interpolation_end(
                    source, index + dollars, dollars, nesting + 1
                )
            else:
                index += 1

    # Invalid or incomplete source: hide the suffix rather than invent code.
    return len(source)


def _whole_token(
    source: str, plain: re.Match[str], nesting: int = 0
) -> _TokenMatch:
    """Extend ``$"{row["id"]}"`` past the quotes inside its holes."""
    literal = interpolated_literal(source, plain.start(), nesting)
    if literal is None:
        return plain
    return _ScannedToken(source, plain.start(), literal[0])


def interpolated_literal(
    source: str, start: int, nesting: int = 0
) -> tuple[int, tuple[tuple[int, int], ...]] | None:
    """End offset and hole spans of the ``$"..."`` literal that begins at
    ``start``; None when no closed interpolated literal begins there."""
    opener = _INTERPOLATED_OPENER_RE.match(source, start)
    if opener is None or nesting >= _MAX_RAW_NESTING:
        return None
    text = _VERBATIM_TEXT_RE if "@" in opener.group() else _REGULAR_TEXT_RE
    holes: list[tuple[int, int]] = []
    index = text.match(source, opener.end()).end()
    while source.startswith("{", index):
        close = _interpolation_end(source, index + 1, 1, nesting + 1)
        holes.append((index + 1, close - 1))
        index = text.match(source, close).end()
    if not source.startswith('"', index):
        return None
    return index + 1, tuple(holes)


def _interpolation_end(source: str, start: int, brace_count: int, nesting: int) -> int:
    closing = "}" * brace_count
    depth = 0
    index = start
    while index < len(source):
        literal_end = _literal_end(source, index, nesting)
        if literal_end > index:
            index = literal_end
            continue
        if depth == 0 and source[index] in "}:":
            # Only a format such as ``{day:dd'/'MM}`` follows an outer colon.
            close = source.find(closing, index)
            return close + brace_count if close >= 0 else len(source)
        depth = max(depth + _DEPTH_STEPS.get(source[index], 0), 0)
        index += 1
    return len(source)


def _literal_end(source: str, index: int, nesting: int) -> int:
    """End of the comment or literal at ``index``, or ``index`` for code."""
    raw = _RAW_START_RE.match(source, index)
    if raw is not None:
        return _raw_literal_end(source, raw, nesting)
    plain = _PLAIN_TOKEN_RE.match(source, index)
    if plain is None:
        return index
    return _whole_token(source, plain, nesting).end()


def matching_brace(text: str, open_brace: int) -> int:
    depth = 0
    for index in range(open_brace, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    return -1


def mask_comments_and_strings(source: str) -> str:
    """Mask comments and literals without changing offsets or line numbers.

    Raw strings, including interpolated raw strings, are masked as a whole.
    Their interpolation holes are located only to find the closing delimiter;
    expressions inside the holes remain masked.
    """
    chars = list(source)
    for token in _TOKEN_RE.finditer(source):
        chars[token.start() : token.end()] = _mask_token(token)
    return _VERBATIM_NAME_RE.sub(" ", "".join(chars))


def _mask_token(match: _TokenMatch) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group())


def _argument_spans(masked: str, start: int, end: int) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    depth = 0
    begin = start
    for index in range(start, end):
        char = masked[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            spans.append((begin, index))
            begin = index + 1
    spans.append((begin, end))
    return spans
