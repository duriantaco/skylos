"""Statement and expression boundaries in comment/string-masked Kotlin code."""

from __future__ import annotations

import re
from collections.abc import Iterator

from skylos.visitors.languages.kotlin._lex import KotlinSource

Span = tuple[int, int]

IDENT = r"(?:`[^`\n]+`|[A-Za-z_]\w*)"
GENERIC = r"<(?:[^<>\n]|<(?:[^<>\n]|<[^<>\n]*>)*>)*>"
IDENT_RE = re.compile(IDENT)

TOKEN_RE = re.compile(
    r"`[^`\n]+`|[^\W\d]\w*|\d[\w.]*|===|!==|==|!=|&&|\|\||\?:|\?\.|->|!!|::|"
    r"\+=|-=|<=|>=|\S|\n"
)
_BODY_HEADER_RE = re.compile(r"\b(?:if|for|while|when|catch)\s*$")
_BODY_KEYWORD_RE = re.compile(r"\b(?:else|do|try|finally)$")
_DO_RE = re.compile(r"\s*do\b")
_KEYWORD_REACH = 40
_HEADER_REACH = 200
_LIST_TOKEN_RE = re.compile(r"[](){}<>,[]")
_HEADER_TOKEN_RE = re.compile(r"[](){};=\n[]")
_SIGNATURE_TOKEN_RE = re.compile(r"->|[]()<>{};=\n[]")
_EXPRESSION_TOKEN_RE = re.compile(r"[](){},;\n[]")


def trim(code: str, start: int, end: int) -> Span:
    while start < end and code[start].isspace():
        start += 1
    while end > start and code[end - 1].isspace():
        end -= 1
    return start, end


def top_tokens(lexed: KotlinSource, start: int, end: int) -> Iterator[tuple[int, str]]:
    """Yield tokens outside brackets and strings; a bracket yields its opener."""
    code = lexed.code
    position = start
    while match := TOKEN_RE.search(code, position, end):
        position = match.start()
        token = match.group(0)
        yield position, token
        literal = lexed.string_at(position) if token == '"' else None
        if literal is not None:
            position = literal.end
        elif token in "([{":
            position = lexed.close_of(position) + 1
            if position == 0:
                return
        else:
            position = match.end()


def split_operator(
    lexed: KotlinSource, start: int, end: int, operator: str
) -> list[Span]:
    parts = []
    for position, token in top_tokens(lexed, start, end):
        if token == operator:
            parts.append((start, position))
            start = position + len(operator)
    parts.append((start, end))
    return parts


def _awaits_body(code: str, start: int, end: int) -> bool:
    """Whether ``code[start:end]`` ends with a header whose body is on the next line."""
    if _BODY_KEYWORD_RE.search(code, max(start, end - _KEYWORD_REACH), end):
        return True
    if code[end - 1] != ")" or _DO_RE.match(code, start, end):
        return False
    opening = matching_open(code, end - 1)
    return opening >= start and bool(
        _BODY_HEADER_RE.search(code, max(start, opening - _KEYWORD_REACH), opening)
    )


def matching_open(code: str, close_index: int, pair: str = "()") -> int:
    depth = 0
    for index in range(close_index, -1, -1):
        char = code[index]
        if char == pair[1]:
            depth += 1
        elif char == pair[0]:
            depth -= 1
            if depth == 0:
                return index
    return -1


def split_top_level(text: str) -> list[str]:
    return [text[start:end] for start, end in split_spans(text, 0, len(text))]


def split_spans(text: str, start: int, end: int) -> list[tuple[int, int]]:
    if end == -1 or start >= end:
        return []
    spans = []
    depth = 0
    piece_start = start
    for match in _LIST_TOKEN_RE.finditer(text, start, end):
        if match.group(0) != ",":
            depth = max(depth + _nesting(text, match.start()), 0)
        elif depth == 0:
            spans.append((piece_start, match.start()))
            piece_start = match.end()
    spans.append((piece_start, end))
    return [span for span in spans if text[span[0] : span[1]].strip()]


def _nesting(text: str, index: int) -> int:
    char = text[index]
    if char == "<":
        return int(looks_generic(text, index))
    if char == ">":
        return 0 if index > 0 and text[index - 1] in "-=" else -1
    return 1 if char in "([{" else -1


def looks_generic(text: str, index: int) -> bool:
    return (
        index > 0
        and (text[index - 1].isalnum() or text[index - 1] == "_")
        and text[index - 1 : index + 2] != "< "
    )


def occurrences(lexed: KotlinSource, subjects: set[str], span: Span) -> Iterator[Span]:
    """Yield where names, or expressions written like ``File(a, b)``, are used."""
    start, end = span
    if not subjects:
        return
    for match in IDENT_RE.finditer(lexed.code, start, end):
        if match.group(0).strip("`") in subjects and not _is_member(
            lexed.code, start, match.start()
        ):
            yield match.span()
    for subject in subjects:
        position = lexed.text.find(subject, start, end) if "(" in subject else -1
        while position != -1:
            before = lexed.code[position - 1 : position]
            if not (before.isalnum() or before in {"_", "."}):
                yield position, position + len(subject)
            position = lexed.text.find(subject, position + 1, end)


def names_in(text: str) -> set[str]:
    return {match.group(0).strip("`") for match in IDENT_RE.finditer(text)}


def _is_member(code: str, start: int, position: int) -> bool:
    before = code[start:position][-_KEYWORD_REACH:].rstrip()
    return before.endswith(".") and not before.endswith("..")


def skip_space(code: str, index: int) -> int:
    while index < len(code) and code[index] in " \t\r\n":
        index += 1
    return index


def body_brace(code: str, index: int) -> int:
    """Position of the ``{`` after a class header, or -1 for a class without one."""
    depth = 0
    for match in _HEADER_TOKEN_RE.finditer(code, index):
        char = match.group(0)
        position = match.start()
        if char in "([":
            depth += 1
        elif char in ")]":
            depth = max(depth - 1, 0)
        elif depth == 0 and char == "{":
            return position
        elif depth == 0 and not (
            char == "\n" and _class_header_goes_on(code, index, position)
        ):
            return -1
    return -1


def _class_header_goes_on(code: str, start: int, newline: int) -> bool:
    rest = code[newline + 1 : newline + _HEADER_REACH].lstrip()
    return rest.startswith(("{", ":", ",", "where", "(")) or code[
        start:newline
    ].rstrip().endswith((",", ":", "("))


def function_body(lexed: KotlinSource, index: int) -> tuple[int, int] | None:
    """Span of the body of a function whose parameter list ends before ``index``."""
    code = lexed.code
    depth = 0
    for match in _SIGNATURE_TOKEN_RE.finditer(code, index):
        char = match.group(0)
        position = match.start()
        if char in "([<":
            depth += 1
        elif char in ")]>":
            depth = max(depth - 1, 0)
        elif depth > 0 or char == "->":
            continue
        elif char == "{":
            close = lexed.close_of(position)
            return (position + 1, close) if close != -1 else None
        elif char == "=":
            end = expression_tail_end(code, position + 1, len(code))
            return position + 1, end
        elif not _signature_goes_on(code, index, position):
            return None
    return None


def _signature_goes_on(code: str, start: int, position: int) -> bool:
    before = code[start:position].strip()
    if before.endswith(":"):
        return True
    rest = code[position + 1 : position + _HEADER_REACH].lstrip()
    return code[position] == "\n" and (
        not before or rest.startswith(("=", "{", ":", "where"))
    )


def expression_tail_end(code: str, start: int, limit: int) -> int:
    depth = 0
    for match in _EXPRESSION_TOKEN_RE.finditer(code, start, limit):
        char = match.group(0)
        position = match.start()
        if char in "([{":
            depth += 1
        elif depth > 0:
            depth -= char in ")]}"
        elif char != "\n" or not _line_goes_on(code, start, position, limit):
            return position
    return limit


def _line_goes_on(code: str, start: int, newline: int, limit: int) -> bool:
    return not code[start:newline].strip() or continues(code, start, newline, limit)


def continues(code: str, stmt_start: int, newline: int, limit: int) -> bool:
    end = trim(code, stmt_start, newline)[1]
    if end == stmt_start or _awaits_body(code, stmt_start, end):
        return True
    tail = code[max(stmt_start, end - 2) : end]
    if tail in {"++", "--", "!!"}:
        return False
    if tail in {"?:", "->"} or tail[-1] in "=+-*/%&|.,(:[":
        return True
    following = code[newline + 1 : min(limit, newline + 200)].lstrip()
    if following.startswith(
        ("?.", "?:", ".", "&&", "||", "as ", "as?", ":")
    ) and not following.startswith(".."):
        return True
    return bool(re.match(r"(?:else|catch|finally)\b", following))


def statements(lexed: KotlinSource, start: int, end: int) -> list[tuple[int, int]]:
    code = lexed.code
    statements = []
    stmt_start = start
    position = start
    while position < end:
        char = code[position]
        if char in "([{":
            close = lexed.close_of(position)
            if start <= close < end:
                position = close + 1
                continue
        elif char == ";":
            statements.append((stmt_start, position))
            stmt_start = position + 1
        elif char == "\n":
            if code[stmt_start:position].strip() and not continues(
                code, stmt_start, position, end
            ):
                statements.append((stmt_start, position))
                stmt_start = position + 1
        position += 1
    if code[stmt_start:end].strip():
        statements.append((stmt_start, end))
    return statements


def statement_rest(after: str) -> str:
    end = len(after)
    for index, char in enumerate(after):
        if char in "\n;,)}":
            end = index
            break
    return after[:end]
