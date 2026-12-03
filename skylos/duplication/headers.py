"""Discard import declarations from a lexed duplication token stream."""

from __future__ import annotations

from collections.abc import Iterator

from skylos.duplication.lexical import Lexeme

_PHP_INCLUDE = {"require", "require_once", "include", "include_once"}
_RUBY_INCLUDE = {"require", "require_relative"}
_IMPORT = "import"
_PACKAGE = "package"
_NAMESPACE = "namespace"


def _is_text(tokens: list[Lexeme], i: int, *texts: str) -> bool:
    return i < len(tokens) and tokens[i].text in texts


def _is_kind(tokens: list[Lexeme], i: int, kind: str) -> bool:
    return i < len(tokens) and tokens[i].kind == kind


def _after_statement(tokens: list[Lexeme], end: int) -> int:
    return end + 1 if _is_text(tokens, end, ";") else end


def _end_of_line(tokens: list[Lexeme], start: int) -> int:
    end = start + 1
    while end < len(tokens) and tokens[end].line <= tokens[end - 1].end_line:
        end += 1
    return end


def _after_group(
    tokens: list[Lexeme], start: int, opening: str, closing: str
) -> int | None:
    depth = 0
    for i in range(start, len(tokens)):
        text = tokens[i].text
        if text == opening:
            depth += 1
        elif text == closing:
            depth -= 1
            if depth == 0:
                return i + 1
    return None


def _after_qualified_name(tokens: list[Lexeme], start: int) -> int:
    end = start + 1
    if _is_text(tokens, end, "::") and _is_kind(tokens, end + 1, "name"):
        end += 2
    while _is_text(tokens, end, ".") and _is_kind(tokens, end + 1, "name"):
        end += 2
    return end


def _directive_shape(tokens: list[Lexeme], end: int) -> bool:
    return (
        end == len(tokens)
        or tokens[end].text in {";", "}"}
        or tokens[end].line > tokens[end - 1].end_line
    )


def _literal_header(tokens: list[Lexeme], start: int) -> int | None:
    if _is_kind(tokens, start, "str"):
        end = start + 1
    elif (
        _is_text(tokens, start, "(")
        and _is_kind(tokens, start + 1, "str")
        and _is_text(tokens, start + 2, ")")
    ):
        end = start + 3
    else:
        return None
    return _after_statement(tokens, end) if _directive_shape(tokens, end) else None


def _after_ecma_names(tokens: list[Lexeme], start: int) -> int | None:
    if _is_text(tokens, start, "{"):
        return _after_group(tokens, start, "{", "}")
    if _is_text(tokens, start, "*"):
        return start + 3 if _is_text(tokens, start + 1, "as") else start + 1
    if _is_kind(tokens, start, "name"):
        end = start + 1
        if _is_text(tokens, end, ",") and _is_text(tokens, end + 1, "{", "*"):
            return _after_ecma_names(tokens, end + 1)
        return end
    return None


def _after_ecma_from(tokens: list[Lexeme], end: int) -> int | None:
    if not _is_kind(tokens, end, "str"):
        return None
    end += 1
    if _is_text(tokens, end, "assert", "with") and _is_text(tokens, end + 1, "{"):
        end = _after_group(tokens, end + 1, "{", "}")
    return _after_statement(tokens, end) if end is not None else None


def _ecma_statement_end(
    tokens: list[Lexeme], start: int, end: int, *, importing: bool
) -> int | None:
    if _is_text(tokens, end, "from"):
        return _after_ecma_from(tokens, end + 1)
    if (
        importing
        and _is_text(tokens, end, "=")
        and _is_text(tokens, end + 1, "require")
    ):
        return _literal_header(tokens, end + 2)
    if not importing and _is_text(tokens, start, "{") and _directive_shape(tokens, end):
        return _after_statement(tokens, end)
    return None


def _ecma_header(tokens: list[Lexeme], start: int) -> int | None:
    importing = tokens[start].text == _IMPORT
    i = start + 1
    if importing and _is_kind(tokens, i, "str"):
        return _after_ecma_from(tokens, i)
    if _is_text(tokens, i, "type") and not _is_text(tokens, i + 1, "from", ","):
        i += 1
    if not importing and not _is_text(tokens, i, "{", "*"):
        return None
    end = _after_ecma_names(tokens, i)
    return (
        _ecma_statement_end(tokens, i, end, importing=importing)
        if end is not None
        else None
    )


def _csharp_using_start(tokens: list[Lexeme], start: int) -> int:
    start += 1
    for modifier in ("unsafe", "static"):
        if _is_text(tokens, start, modifier):
            start += 1
    return start


def _csharp_using(tokens: list[Lexeme], start: int) -> int | None:
    if _is_text(tokens, start, "global"):
        start += 1
    if not _is_text(tokens, start, "using") or _is_text(tokens, start + 1, "var", "("):
        return None
    i = _csharp_using_start(tokens, start)
    if not _is_kind(tokens, i, "name"):
        return None
    end = _after_qualified_name(tokens, i)
    if _is_text(tokens, end, "=") and _is_kind(tokens, end + 1, "name"):
        return _semicolon_header(tokens, end + 1)
    return end + 1 if _is_text(tokens, end, ";") else None


def _csharp_header(tokens: list[Lexeme], start: int) -> int | None:
    if _is_text(tokens, start, _NAMESPACE) and _is_kind(tokens, start + 1, "name"):
        return _after_statement(tokens, _after_qualified_name(tokens, start + 1))
    return _csharp_using(tokens, start)


def _go_header(tokens: list[Lexeme], start: int) -> int | None:
    i = start + 1
    if tokens[start].text == _PACKAGE:
        return _after_statement(tokens, i + 1) if _is_kind(tokens, i, "name") else None
    if tokens[start].text != _IMPORT:
        return None
    if _is_text(tokens, i, "("):
        end = _after_group(tokens, i, "(", ")")
        return _after_statement(tokens, end) if end is not None else None
    if _is_kind(tokens, i, "name") or _is_text(tokens, i, "."):
        i += 1
    return _after_statement(tokens, i + 1) if _is_kind(tokens, i, "str") else None


def _semicolon_header(
    tokens: list[Lexeme], start: int, *, group: tuple[str, str] | None = None
) -> int | None:
    i = start
    while i < len(tokens):
        text = tokens[i].text
        if text == ";":
            return i + 1
        if group is not None and text == group[0]:
            end = _after_group(tokens, i, *group)
            if end is None:
                return None
            i = end
            continue
        if text in {"{", "}", "("}:
            return None
        i += 1
    return None


def _rust_header(tokens: list[Lexeme], start: int) -> int | None:
    if _is_text(tokens, start, "pub"):
        start += 1
        if _is_text(tokens, start, "("):
            end = _after_group(tokens, start, "(", ")")
            if end is None:
                return None
            start = end
    if _is_text(tokens, start, "use") and not _is_text(tokens, start + 1, "<"):
        return _semicolon_header(tokens, start + 1, group=("{", "}"))
    if _is_text(tokens, start, "extern") and _is_text(tokens, start + 1, "crate"):
        return _semicolon_header(tokens, start + 2)
    return None


def _php_header(tokens: list[Lexeme], start: int) -> int | None:
    name = tokens[start].text
    if name in _PHP_INCLUDE:
        return _literal_header(tokens, start + 1)
    if name == "use":
        return _semicolon_header(tokens, start + 1, group=("{", "}"))
    if name == _NAMESPACE:
        return _semicolon_header(tokens, start + 1)
    return None


def _cpp_header(tokens: list[Lexeme], start: int) -> int | None:
    if _is_text(tokens, start, "#") and _is_text(tokens, start + 1, "include"):
        return _end_of_line(tokens, start)
    if _is_text(tokens, start, "using") and _is_text(tokens, start + 1, _NAMESPACE):
        return _semicolon_header(tokens, start + 2)
    return None


def _shell_header(tokens: list[Lexeme], start: int) -> int | None:
    if tokens[start].text != "source":
        return None
    end = start + 1
    while end < len(tokens) and tokens[end].line == tokens[start].line:
        if tokens[end].text in {";", "&&", "||", "|", "&", ")", "}"}:
            break
        end += 1
    return _after_statement(tokens, end) if end > start + 1 else None


def _line_header(tokens: list[Lexeme], start: int) -> int | None:
    if _is_text(tokens, start, _IMPORT, _PACKAGE):
        return _end_of_line(tokens, start)
    return None


_HEADER_RECOGNIZERS = {
    "cpp": _cpp_header,
    "csharp": _csharp_header,
    "dart": lambda tokens, i: (
        _semicolon_header(tokens, i + 1, group=("(", ")"))
        if _is_text(tokens, i, _IMPORT, "export", "part")
        else None
    ),
    "ecmascript": _ecma_header,
    "go": _go_header,
    "java": lambda tokens, i: (
        _semicolon_header(tokens, i + 1)
        if _is_text(tokens, i, _IMPORT, _PACKAGE)
        else None
    ),
    "kotlin": _line_header,
    "php": _php_header,
    "ruby": lambda tokens, i: (
        _literal_header(tokens, i + 1) if tokens[i].text in _RUBY_INCLUDE else None
    ),
    "rust": _rust_header,
    "shell": _shell_header,
    "swift": _line_header,
}


def without_headers(tokens: list[Lexeme], family: str) -> Iterator[Lexeme]:
    """Keep statement bodies and code sharing a line with an import."""
    recognize = _HEADER_RECOGNIZERS.get(family)
    if recognize is None:
        yield from tokens
        return
    i = 0
    while i < len(tokens):
        current = tokens[i]
        previous = tokens[i - 1] if i else None
        if (
            previous is None
            or current.line > previous.end_line
            or previous.text in {";", "{", "}"}
        ):
            end = recognize(tokens, i)
            if end is not None:
                i = end
                continue
        yield current
        i += 1
