"""Where a chain of calls and property reads such as ``a.b(c)?.d`` begins."""

from __future__ import annotations

from skylos.visitors.languages.kotlin._lex import KotlinSource
from skylos.visitors.languages.kotlin._syntax import matching_open


def _skip_back(code: str, index: int, blanks: str) -> int:
    while index >= 0 and code[index] in blanks:
        index -= 1
    return index


def _is_word(code: str, index: int) -> bool:
    return index >= 0 and (code[index].isalnum() or code[index] in "_`")


def chain_start(code: str, index: int, lexed: KotlinSource) -> int:
    """Start of the expression, such as ``a.b(c)[d]!!``, that ends at ``index``."""
    start = index + 1
    while (index := _skip_back(code, index, " \t")) >= 0:
        if code.startswith("!!", max(index - 1, 0)):
            index -= 2
            continue
        start, index = _chain_link(code, index, start, lexed)
    return start


def _chain_link(
    code: str, index: int, start: int, lexed: KotlinSource
) -> tuple[int, int]:
    """Start of the link that ends at ``index`` and the end of the one before it.

    The second number is -1 when the expression has no earlier link.
    """
    char = code[index]
    if char in ")]":
        opening = matching_open(code, index, "()" if char == ")" else "[]")
        return max(opening, 0), _before_group(code, opening)
    if char == '"':
        literal = lexed.string_ending_at(index + 1)
        return literal.start if literal else start, -1
    if char == ">":
        return start, _generic_start(code, index) - 1
    if not _is_word(code, index):
        return start, -1
    while _is_word(code, index):
        index -= 1
    dot = _skip_back(code, index, " \t\n")
    return index + 1, _before_dot(code, dot) if code[dot : dot + 1] == "." else -1


def _before_group(code: str, opening: int) -> int:
    index = _skip_back(code, opening - 1, " \t")
    if _is_word(code, index) or code[index : index + 1] == ">":
        return index
    return _before_dot(code, index) if code[index : index + 1] == "." else -1


def _generic_start(code: str, index: int) -> int:
    """Position of the ``<`` for the ``>`` at ``index``; 0 when there is none."""
    depth = 0
    while index > 0 and code[index] not in "\n;={}":
        depth += (code[index] == ">") - (code[index] == "<")
        if depth == 0:
            return index
        index -= 1
    return 0


def receiver_start(lexed: KotlinSource, access: int) -> int:
    """Start of the expression that the ``.``, ``?.`` or ``[`` at ``access`` reads."""
    last = access - 1
    blanks = " \t" if lexed.code.startswith("[", access) else " \t\r\n"
    while last >= 0 and lexed.code[last] in blanks:
        last -= 1
    return chain_start(lexed.code, last, lexed)


def _before_dot(code: str, dot: int) -> int:
    """Last character of what a ``.`` or ``?.`` is applied to."""
    index = dot - 1
    if index >= 0 and code[index] == "?":
        index -= 1
    while index >= 0 and code[index] in " \t\r\n":
        index -= 1
    return index
