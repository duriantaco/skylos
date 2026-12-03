"""Multi-language source tokenizer for copy-paste duplication detection."""

from __future__ import annotations

import ast
import io
import keyword
import token
import tokenize
from collections.abc import Iterator
from pathlib import Path

from skylos.duplication.headers import without_headers
from skylos.duplication.lexical import Lexeme, lex_source
from skylos.duplication.models import TokenizedFile
from skylos.rules.quality._code_lines import _docstring_spans

_PYTHON_FAMILY = "python"

SUFFIX_TO_FAMILY: dict[str, str] = {
    ".py": _PYTHON_FAMILY,
    ".pyw": _PYTHON_FAMILY,
    ".ts": "ecmascript",
    ".tsx": "ecmascript",
    ".js": "ecmascript",
    ".jsx": "ecmascript",
    ".mjs": "ecmascript",
    ".cjs": "ecmascript",
    ".mts": "ecmascript",
    ".cts": "ecmascript",
    ".java": "java",
    ".go": "go",
    ".cs": "csharp",
    ".rs": "rust",
    ".php": "php",
    ".phtml": "php",
    ".rb": "ruby",
    ".c": "cpp",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".h": "cpp",
    ".hpp": "cpp",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
    ".dart": "dart",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".sql": "sql",
}

_EXCLUDED_DECLARATION_SUFFIXES = (".pyi", ".d.ts", ".d.mts", ".d.cts")
_PYTHON_KEYWORDS = frozenset(keyword.kwlist) | {"None", "True", "False", "self", "cls"}
_PYTHON_TRIVIA = {tokenize.COMMENT, tokenize.NL, tokenize.ENCODING, tokenize.ENDMARKER}
_FSTRING_LITERALS = {
    kind: label
    for name, label in (
        ("FSTRING_START", "$FSTR"),
        ("FSTRING_MIDDLE", "$TEXT"),
        ("FSTRING_END", "$FEND"),
    )
    if (kind := getattr(token, name, None)) is not None
}

_COMMON_KEYWORDS = frozenset(
    {
        "abstract",
        "as",
        "async",
        "await",
        "bool",
        "break",
        "byte",
        "case",
        "catch",
        "char",
        "class",
        "const",
        "continue",
        "def",
        "default",
        "defer",
        "delete",
        "do",
        "double",
        "elif",
        "else",
        "end",
        "enum",
        "export",
        "extends",
        "extern",
        "false",
        "final",
        "finally",
        "float",
        "fn",
        "for",
        "from",
        "func",
        "function",
        "go",
        "goto",
        "guard",
        "if",
        "impl",
        "implements",
        "import",
        "in",
        "int",
        "interface",
        "internal",
        "is",
        "let",
        "long",
        "loop",
        "match",
        "mod",
        "module",
        "mut",
        "namespace",
        "new",
        "nil",
        "null",
        "object",
        "override",
        "package",
        "private",
        "protected",
        "pub",
        "public",
        "range",
        "readonly",
        "ref",
        "require",
        "return",
        "select",
        "self",
        "short",
        "sizeof",
        "static",
        "string",
        "struct",
        "super",
        "switch",
        "template",
        "then",
        "this",
        "throw",
        "throws",
        "trait",
        "true",
        "try",
        "type",
        "typedef",
        "typeof",
        "undefined",
        "unsafe",
        "unsigned",
        "use",
        "using",
        "val",
        "var",
        "virtual",
        "void",
        "where",
        "while",
        "with",
        "yield",
    }
)


def language_family_for_path(rel_path: str | Path) -> str | None:
    """Return the CPD language family for a source path, or None if unsupported."""
    lower = str(rel_path).lower()
    if lower.endswith(_EXCLUDED_DECLARATION_SUFFIXES):
        return None
    return SUFFIX_TO_FAMILY.get(Path(lower).suffix)


def _normalize_python_token(
    tok: tokenize.TokenInfo, *, ignore_identifiers: bool, ignore_literals: bool
) -> str:
    if ignore_literals:
        if tok.type == tokenize.STRING:
            return "$STR"
        if tok.type == tokenize.NUMBER:
            return "$NUM"
        if tok.type in _FSTRING_LITERALS:
            return _FSTRING_LITERALS[tok.type]
    if (
        ignore_identifiers
        and tok.type == tokenize.NAME
        and tok.string not in _PYTHON_KEYWORDS
    ):
        return "$ID"
    return tok.string


_Position = tuple[int, int]
_Span = tuple[_Position, _Position]


def _ast_position(lines: list[str], position: _Position) -> _Position:
    row, column = position
    line = lines[row - 1]
    if line.isascii():
        return position
    byte_prefix = line.encode("utf-8")[:column]
    return row, len(byte_prefix.decode("utf-8"))


def _python_header_spans(source: str) -> Iterator[_Span]:
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return
    yield from _docstring_spans(tree)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            assert node.end_lineno is not None and node.end_col_offset is not None
            yield (node.lineno, node.col_offset), (node.end_lineno, node.end_col_offset)


def _python_headers(source: str) -> dict[int, list[_Span]]:
    lines = source.split("\n")
    by_line: dict[int, list[_Span]] = {}
    for first, last in _python_header_spans(source):
        span = _ast_position(lines, first), _ast_position(lines, last)
        for line in range(first[0], last[0] + 1):
            by_line.setdefault(line, []).append(span)
    return by_line


class _PythonTokenFilter:
    def __init__(self, headers: dict[int, list[_Span]]) -> None:
        self.headers = headers
        self.lines: list[int] = []
        self.tokens: list[str] = []
        self.layout: list[str] = []
        self.has_statement_tokens = False
        self.header_on_line = False

    def _append(self, value: str, line: int) -> None:
        self.tokens.append(value)
        self.lines.append(line)

    def _flush_layout(self, line: int) -> None:
        for symbol in self.layout:
            self._append(symbol, line)
        self.layout.clear()

    def _filtered_header(self, tok: tokenize.TokenInfo) -> bool:
        if tok.string == ";" and self.header_on_line:
            self.header_on_line = False
            return True
        self.header_on_line = any(
            start <= tok.start and tok.end <= end
            for start, end in self.headers.get(tok.start[0], ())
        )
        return self.header_on_line

    def feed(
        self,
        tok: tokenize.TokenInfo,
        *,
        ignore_identifiers: bool,
        ignore_literals: bool,
    ) -> None:
        if tok.type in _PYTHON_TRIVIA:
            return
        if tok.type == tokenize.INDENT:
            self.layout.append("\0indent")
            return
        if tok.type == tokenize.DEDENT:
            if self.lines:
                self._flush_layout(self.lines[-1])
                self._append("\0dedent", self.lines[-1])
            return
        if tok.type == tokenize.NEWLINE:
            if self.has_statement_tokens:
                self._append("\0newline", self.lines[-1])
            self.has_statement_tokens = self.header_on_line = False
            return
        if self._filtered_header(tok):
            return
        line = tok.start[0]
        self._flush_layout(line)
        self._append(
            _normalize_python_token(
                tok,
                ignore_identifiers=ignore_identifiers,
                ignore_literals=ignore_literals,
            ),
            line,
        )
        self.has_statement_tokens = True

    def finish(self, rel_path: str) -> TokenizedFile:
        if self.lines:
            self._flush_layout(self.lines[-1])
        return _tokenized_file(rel_path, _PYTHON_FAMILY, self.tokens, self.lines)


def _tokenize_python(
    rel_path: str, source: str, *, ignore_identifiers: bool, ignore_literals: bool
) -> TokenizedFile:
    state = _PythonTokenFilter(_python_headers(source))
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            state.feed(
                tok,
                ignore_identifiers=ignore_identifiers,
                ignore_literals=ignore_literals,
            )
    except (tokenize.TokenError, IndentationError):
        return _tokenize_generic(
            rel_path,
            _PYTHON_FAMILY,
            source,
            ignore_identifiers=ignore_identifiers,
            ignore_literals=ignore_literals,
        )
    return state.finish(rel_path)


def _normalize_generic_token(
    tok: Lexeme, *, ignore_identifiers: bool, ignore_literals: bool
) -> str:
    if ignore_literals and tok.kind == "str":
        return "$STR"
    if ignore_literals and tok.kind == "number":
        return "$NUM"
    if ignore_identifiers and tok.kind == "name" and tok.text not in _COMMON_KEYWORDS:
        return "$ID"
    return tok.text


def _tokenized_file(
    rel_path: str, family: str, tokens: list[str], lines: list[int]
) -> TokenizedFile:
    return TokenizedFile(
        path=rel_path,
        family=family,
        tokens=tuple(tokens),
        lines=tuple(lines),
        meaningful_lines=frozenset(lines),
    )


def _tokenize_generic(
    rel_path: str,
    family: str,
    source: str,
    *,
    ignore_identifiers: bool,
    ignore_literals: bool,
) -> TokenizedFile:
    tokens = []
    lines = []
    for tok in without_headers(lex_source(source, family), family):
        tokens.append(
            _normalize_generic_token(
                tok,
                ignore_identifiers=ignore_identifiers,
                ignore_literals=ignore_literals,
            )
        )
        lines.append(tok.line)
    return _tokenized_file(rel_path, family, tokens, lines)


def tokenize_source(
    rel_path: str,
    source: str,
    *,
    ignore_identifiers: bool = False,
    ignore_literals: bool = False,
) -> TokenizedFile | None:
    """Tokenize source text for its detected language family."""
    family = language_family_for_path(rel_path)
    if family is None:
        return None
    if family == _PYTHON_FAMILY:
        return _tokenize_python(
            rel_path,
            source,
            ignore_identifiers=ignore_identifiers,
            ignore_literals=ignore_literals,
        )
    return _tokenize_generic(
        rel_path,
        family,
        source,
        ignore_identifiers=ignore_identifiers,
        ignore_literals=ignore_literals,
    )
