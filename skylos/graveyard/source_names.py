"""Tell a line that defines a name from a line that uses it, without parsing the language."""

from __future__ import annotations

import io
import re
import tokenize
from collections.abc import Iterable, Iterator

CODE_SUFFIXES = tuple(
    "py pyi pyx js jsx ts tsx mjs cjs vue svelte go java kt rs php rb cs swift dart scala "
    "html j2 jinja jinja2 toml cfg ini yml yaml sh bash ps1 bat mk mts cts".split()
)
HASH_COMMENT_SUFFIXES = frozenset("py pyi pyx rb".split())
MARKUP_SUFFIXES = frozenset("html vue svelte j2 jinja jinja2".split())
# ``${#name}`` is no comment, and configuration files hold shell commands, so
# every mention in these files counts as a use.
SHELL_SUFFIXES = frozenset("sh bash ps1 bat mk yml yaml toml cfg ini".split())

_SAMPLES = r"examples?|samples?|snippets?|demos?|fixtures?|testdata|evals?"
_THIRD_PARTY = r"_?vendor(ed)?|third[_-]?party|3rdparty|node_modules|site-packages"
TEST_PATH = re.compile(
    r"(^|/)(tests?|testing|__tests__|spec)/|(^|/)(test_[^/]*|conftest)\.py$"
    r"|_test\.\w+$|\.(test|spec)\.\w+$"
)
TEST_FOLDER_NAME = re.compile(r"(^|/)[\w-]+[_-]tests?/", re.I)
VENDORED_PATH = re.compile(rf"(^|/)({_THIRD_PARTY})/", re.I)
SAMPLE_PATH = re.compile(rf"(^|/)({_SAMPLES})/", re.I)
SKIPPED_FOLDER = re.compile(
    rf"tests?|testing|__tests__|docs?|{_THIRD_PARTY}|{_SAMPLES}", re.I
)

_WORD = re.compile(r"\w+")
_DEFINITION = (
    r"(?:\b(?:def|class|function|func|fn|const|let|var|interface|type|enum|struct|trait)"
    r"\s+(?:\([^)]*\)\s*)?{name}\b)|(?:^\s*{name}\s*(?::[^=]+)?=[^=])"
)
ROLES = ("defs", "uses", "tests", "vendored")


def language(path: str) -> str:
    name = path.rsplit("/", 1)[-1]
    if name in ("Makefile", "makefile", "GNUmakefile"):
        return "mk"
    return name.rsplit(".", 1)[-1]


def is_outside_product_code(path: str) -> bool:
    patterns = (TEST_PATH, TEST_FOLDER_NAME, VENDORED_PATH, SAMPLE_PATH)
    return any(pattern.search(path) for pattern in patterns)


def _comment_start(line: str, mark: str) -> int | None:
    """Index of the first comment marker outside quotes."""
    quote = None
    skip = False
    for index, char in enumerate(line):
        if skip:
            skip = False
        elif char == "\\":
            skip = True
        elif quote:
            quote = None if char == quote else quote
        elif char in "'\"`":
            quote = char
        elif line.startswith(mark, index) and line[index - 1] in " \t;,{}()[]":
            return index
    return None


def without_comment(line: str, path: str) -> str:
    kind = language(path)
    if kind in SHELL_SUFFIXES:
        return line
    hashes = kind in HASH_COMMENT_SUFFIXES
    openers = "#" if hashes else ("//", "/*", "*", "<!--")
    if line.lstrip().startswith(openers):
        return ""
    if kind in MARKUP_SUFFIXES:
        return line
    start = _comment_start(line, "#" if hashes else "//")
    return line if start is None else line[:start]


def python_comment_lines(source: str) -> set[int]:
    """Lines with a real comment token, which a ``#`` in a long string is not."""
    try:
        return {
            token.start[0]
            for token in tokenize.generate_tokens(io.StringIO(source).readline)
            if token.type == tokenize.COMMENT
        }
    except (tokenize.TokenError, SyntaxError, ValueError):
        return set()


def empty_count() -> dict[str, int]:
    return dict.fromkeys(ROLES, 0)


class NameReader:
    def __init__(self, names: Iterable[str]):
        self.names = frozenset(names)
        self._definitions = {
            name: re.compile(_DEFINITION.format(name=re.escape(name)))
            for name in self.names
        }

    def mentioned(self, text: str) -> frozenset[str]:
        return self.names.intersection(_WORD.findall(text))

    def roles(self, line: str, path: str) -> Iterator[tuple[str, str]]:
        """Yield each name on the line with what the line does to it."""
        if not self.mentioned(line):
            return
        line = without_comment(line, path)
        for name in self.mentioned(line):
            if VENDORED_PATH.search(path):
                yield name, "vendored"
            elif self._definitions[name].search(line):
                yield name, "defs"
            else:
                yield name, "tests" if TEST_PATH.search(path) else "uses"
