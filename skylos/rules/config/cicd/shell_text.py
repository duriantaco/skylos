"""Reading bash text the way the shell splits it: quoted strings, ``$(...)``
and ``${...}`` groups, words, statements between ``;``, ``&&``, ``||`` and
``|``, and lines with continuations joined and here-document bodies left out.

Used to read ``run:`` blocks; it does not run or expand anything.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

_HEREDOC_RE = re.compile(r"(?<!<)<<-?[ \t]*(['\"]?)(?P<word>[A-Za-z_][A-Za-z0-9_]*)\1")


def quote_end(text: str, index: int) -> int:
    """Index of the quote that closes ``text[index]``, or the text's end."""
    quote = text[index]
    position = index + 1
    while position < len(text):
        char = text[position]
        if quote == '"' and char == "\\":
            position += 2
            continue
        if quote == '"' and text.startswith("$(", position):
            end = closing(text, position + 1, "(", ")")
            if end is None:
                return len(text)
            position = end + 1
            continue
        if char == quote:
            return position
        position += 1
    return len(text)


def closing(text: str, index: int, opener: str, closer: str) -> int | None:
    """Index of the ``closer`` that balances ``text[index]`` (an ``opener``),
    skipping quoted text; None when it is not closed."""
    depth = 0
    position = index
    while position < len(text):
        char = text[position]
        if char in "'\"`":
            position = quote_end(text, position) + 1
            continue
        if char == "\\":
            position += 2
            continue
        if char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return position
        position += 1
    return None


def skip_quoted(text: str, index: int) -> int:
    """Index after the quoted text or escape at ``text[index]``, or after the
    one character there."""
    char = text[index]
    if char in "'\"`":
        return quote_end(text, index) + 1
    if char == "\\":
        return index + 2
    return index + 1


def _skip_unit(text: str, index: int) -> int:
    """Like ``skip_quoted``, also keeping ``(...)`` and ``${...}`` whole."""
    if text[index] == "(" or text.startswith("${", index):
        at = index if text[index] == "(" else index + 1
        opener = text[at]
        end = closing(text, at, opener, ")" if opener == "(" else "}")
        return len(text) if end is None else end + 1
    return skip_quoted(text, index)


def _word_end(text: str, start: int) -> int:
    """End of the shell word at ``text[start]``, keeping quotes, ``$(...)``,
    ``${...}`` and ``(...)`` groups whole."""
    index = start
    while index < len(text) and not text[index].isspace():
        index = _skip_unit(text, index)
    return min(index, len(text))


def words(text: str) -> list[str]:
    words = []
    index = 0
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        end = _word_end(text, index)
        words.append(text[index:end])
        index = end
    return words


def _separator_at(line: str, index: int) -> str | None:
    char = line[index]
    if char not in ";&|":
        return None
    pair = line[index : index + 2]
    if pair in {"&&", "||", ";;"}:
        return pair
    if char == "&" and (
        line[index + 1 : index + 2] == ">" or line[index - 1 : index] in {">", "<"}
    ):
        return None
    return char


def _starts_comment(line: str, index: int) -> bool:
    return line[index] == "#" and (index == 0 or line[index - 1].isspace())


def _paren_depth(char: str, depth: int) -> int:
    if char == "(":
        return depth + 1
    if char == ")":
        return max(0, depth - 1)
    return depth


def statements(line: str) -> Iterator[tuple[str, str]]:
    """Each simple statement on a line with the operator before it: text
    between unquoted ``;``, ``&&``, ``||``, ``|`` and ``&`` outside
    parentheses, up to an unquoted comment."""
    connector = ""
    start = index = depth = 0
    while index < len(line):
        if depth == 0 and _starts_comment(line, index):
            break
        separator = _separator_at(line, index) if depth == 0 else None
        if separator is not None:
            yield connector, line[start:index]
            connector = separator
            index += len(separator)
            start = index
            continue
        depth = _paren_depth(line[index], depth)
        index = skip_quoted(line, index)
    yield connector, line[start:index]


def logical_lines(run: str) -> Iterator[str]:
    """Lines of the block with continuations joined and here-document
    bodies, which are data, skipped."""
    terminator = None
    for line in run.replace("\\\n", " ").splitlines():
        if terminator is not None:
            if line.strip() == terminator:
                terminator = None
            continue
        heredoc = _HEREDOC_RE.search(line)
        if heredoc is not None:
            terminator = heredoc.group("word")
        yield line
