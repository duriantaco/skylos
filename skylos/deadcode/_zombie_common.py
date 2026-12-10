"""Shared data structures and helpers for test-only zombie dead code extraction."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from skylos.core.safe_cache_io import read_text_no_symlink
from skylos.core.test_paths import is_test_code_path

MAX_FILE_BYTES = 2_000_000
KIND_FUNCTION = "function"
KIND_CLASS = "class"
KIND_METHOD = "method"
LANG_PYTHON = "python"
LANG_GO = "go"
LANG_TYPESCRIPT = "typescript"
LANG_RUST = "rust"

IDENT_RE = re.compile(r"\b[A-Za-z_$][A-Za-z0-9_$]*\b")
_TS_TEST_DIR_PARTS = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "e2e", "cypress"}
)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_STRING_LIT_RE = re.compile(
    r'"(?:\\[\s\S]|[^"\\])*"|\'(?:\\[\s\S]|[^\'\\])*\'|`(?:\\[\s\S]|[^`\\])*`'
)
_C_NOISE_RE = re.compile(
    f"{_BLOCK_COMMENT_RE.pattern}|{_LINE_COMMENT_RE.pattern}|{_STRING_LIT_RE.pattern}",
    re.DOTALL,
)
_RUST_NOISE_RE = re.compile(
    r'r(#*)"[\s\S]*?"\1|"(?:\\[\s\S]|[^"\\])*"|'
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[\s\S])|[^'\\\n])'|"
    r"/\*[\s\S]*?\*/|//[^\n]*"
)


@dataclass
class ProdSymbol:
    key: str
    name: str
    simple_name: str
    kind: str
    language: str
    file: str
    line: int
    end_line: int
    loc: int
    is_public_api: bool = False
    is_prod_root: bool = False
    is_private: bool = False
    body_tokens: set[str] = field(default_factory=set)


@dataclass
class ExtractedProject:
    symbols: dict[str, ProdSymbol] = field(default_factory=dict)
    prod_top_tokens: dict[str, set[str]] = field(default_factory=dict)
    test_file_tokens: dict[str, set[str]] = field(default_factory=dict)
    prod_file_paths: set[str] = field(default_factory=set)
    incomplete_languages: set[str] = field(default_factory=set)


def read_text_safe(path: Path) -> str | None:
    return read_text_no_symlink(path, max_bytes=MAX_FILE_BYTES, errors="replace")


def rel_str(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return path.as_posix()


def strip_c_noise(text: str) -> str:
    def replacement(match: re.Match) -> str:
        token = match.group()
        if token.startswith("`") and "${" in token:
            return token
        return " " + "\n" * token.count("\n")

    return _C_NOISE_RE.sub(replacement, text)


def strip_rust_noise(text: str) -> str:
    return _RUST_NOISE_RE.sub(lambda m: " " + "\n" * m.group(0).count("\n"), text)


def brace_block_end(text: str, open_pos: int) -> int:
    depth = 0
    for idx in range(open_pos, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx
    return len(text) - 1


def line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def mask_span(chars: list[str], start: int, end: int) -> None:
    limit = min(end + 1, len(chars))
    for idx in range(start, limit):
        if chars[idx] != "\n":
            chars[idx] = " "


def _is_test_filename(fname: str) -> bool:
    if fname.endswith(("_test.go", "_test.py")) or fname in {
        "conftest.py",
        "tests.rs",
        "test.rs",
    }:
        return True
    if fname.startswith("test_") and fname.endswith(".py"):
        return True
    return any(tok in fname for tok in (".test.", ".spec.", ".cy."))


def is_test_file(path: Path, root: Path) -> bool:
    if is_test_code_path(str(path), project_root=root):
        return True
    parts = [p.lower() for p in Path(rel_str(path, root)).parts]
    fname = parts[-1] if parts else ""
    return any(p in _TS_TEST_DIR_PARTS for p in parts[:-1]) or _is_test_filename(fname)
