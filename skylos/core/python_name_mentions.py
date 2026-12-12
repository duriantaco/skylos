"""Lines that spell a definition's name without being able to refer to it.

Python decides at compile time which names belong to a function. A name that a
function assigns is never the module's function, class or constant of the same
spelling, so such a line is no evidence that the module's one is used. Names a
function imports, or declares ``global``, do reach outside and stay evidence.
A docstring only describes code, except for the examples doctest runs and in a
file that finds its functions by a name it gets while running.
"""

from __future__ import annotations

import ast
import functools
import re
from dataclasses import dataclass, field
from pathlib import Path

from skylos.core.safe_cache_io import read_text_no_symlink

_MAX_SOURCE_BYTES = 2_000_000
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_LINE_END = re.compile(r"\r\n|\r|\n")
_WORD = re.compile(r"\w+")
_EXAMPLE = re.compile(r"\s*(?:[rRuU]?(?:\"\"\"|'''))?\s*(?:>>>|\.\.\.)")
_OWNERS = frozenset({"function", "comprehension"})
_NAMESPACE_READS = frozenset(
    {"__doc__", "dir", "eval", "exec", "globals", "locals", "vars"}
)


@dataclass
class _Scope:
    parent: _Scope | None
    kind: str
    bound: set[str] = field(default_factory=set)
    outside: set[str] = field(default_factory=set)

    def owns(self, name: str) -> bool:
        """Whether ``name``, written in this scope, is a function's variable."""
        if self.kind == "class" and name in self.bound | self.outside:
            return False
        scope: _Scope | None = self
        while scope is not None:
            if scope.kind in _OWNERS and name in scope.outside:
                return False
            if scope.kind in _OWNERS and name in scope.bound:
                return True
            scope = scope.parent
        return False


@dataclass(frozen=True)
class _Mention:
    name: str
    line: int
    column: int
    scope: _Scope
    injectable: bool = False


@dataclass(frozen=True)
class _LineMentions:
    total: int
    own: int
    injectable: int


def _finds_names_at_run_time(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in _NAMESPACE_READS:
            return True
        if not isinstance(node, ast.Call):
            continue
        called = node.func
        name = called.attr if isinstance(called, ast.Attribute) else None
        if isinstance(called, ast.Name):
            name = called.id
        if name == "getattr" and len(node.args) > 1:
            if not isinstance(node.args[1], ast.Constant):
                return True
        elif name == "Fire" and not node.args and not node.keywords:
            return True
    return False


class _Reader(ast.NodeVisitor):
    def __init__(self, source: str):
        self.lines = _LINE_END.split(source)
        self.scope = _Scope(None, "module")
        self.mentions: list[_Mention] = []
        self.function_spans: list[tuple[int, int]] = []
        self.described: set[int] = set()

    def _mention(self, name: str, line: int, column: int, **flags) -> None:
        self.mentions.append(_Mention(name, line, column, self.scope, **flags))

    def _mention_after(self, word: str, name: str, line: int) -> None:
        text = self.lines[line - 1] if line <= len(self.lines) else ""
        match = re.search(rf"\b{word}\s+({re.escape(name)})\b", text)
        if match:
            self._mention(name, line, len(text[: match.start(1)].encode("utf-8")))

    def _visit_all(self, nodes) -> None:
        for node in nodes:
            if node is not None:
                self.visit(node)

    def _inside(self, kind: str, nodes) -> None:
        self.scope = _Scope(self.scope, kind)
        self._visit_all(nodes)
        self.scope = self.scope.parent

    def visit_Name(self, node: ast.Name) -> None:
        if not isinstance(node.ctx, ast.Load):
            self.scope.bound.add(node.id)
        self._mention(node.id, node.lineno, node.col_offset)

    def visit_Expr(self, node: ast.Expr) -> None:
        text = node.value
        if not isinstance(text, ast.Constant) or not isinstance(text.value, str):
            self.generic_visit(node)
            return
        last = node.end_lineno or node.lineno
        after = self.lines[last - 1].encode("utf-8")[node.end_col_offset :].strip()
        if after and not after.startswith(b"#"):
            return
        self.described.update(
            line
            for line in range(node.lineno, last + 1)
            if not _EXAMPLE.match(self.lines[line - 1])
        )

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        inner = self.scope
        while self.scope.kind == "comprehension" and self.scope.parent:
            self.scope = self.scope.parent
        self.visit(node.target)
        self.scope = inner
        self.visit(node.value)

    def _bind_definition(self, node, word: str) -> None:
        self.scope.bound.add(node.name)
        self._mention_after(word, node.name, node.lineno)

    def _visit_function(self, node) -> None:
        arguments = node.args
        every = [
            *arguments.posonlyargs,
            *arguments.args,
            *([arguments.vararg] if arguments.vararg else []),
            *arguments.kwonlyargs,
            *([arguments.kwarg] if arguments.kwarg else []),
        ]
        named = not isinstance(node, ast.Lambda)
        self._visit_all([*arguments.defaults, *arguments.kw_defaults])
        self._visit_all(argument.annotation for argument in every)
        if named:
            self._bind_definition(node, "def")
            self._visit_all([*node.decorator_list, node.returns])
        injectable = named and self.scope.kind == "module"
        self.function_spans.append((node.lineno, node.end_lineno or node.lineno))
        self.scope = _Scope(self.scope, "function")
        for argument in every:
            self.scope.bound.add(argument.arg)
            self._mention(
                argument.arg,
                argument.lineno,
                argument.col_offset,
                injectable=injectable,
            )
        self._visit_all(node.body if named else [node.body])
        self.scope = self.scope.parent

    visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._bind_definition(node, "class")
        self._visit_all([*node.decorator_list, *node.bases, *node.keywords])
        self._inside("class", node.body)

    def _visit_comprehension(self, node) -> None:
        first, *rest = node.generators
        self.visit(first.iter)
        results = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
        self.scope = _Scope(self.scope, "comprehension")
        self._visit_all([first.target, *first.ifs, *rest, *results])
        self.scope = self.scope.parent

    visit_ListComp = visit_SetComp = _visit_comprehension
    visit_DictComp = visit_GeneratorExp = _visit_comprehension

    def _visit_import(self, node) -> None:
        for alias in node.names:
            self.scope.outside.add(alias.asname or alias.name.split(".", 1)[0])

    visit_Import = visit_ImportFrom = _visit_import

    def visit_Global(self, node: ast.Global) -> None:
        self.scope.outside.update(node.names)

    visit_Nonlocal = visit_Global

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.scope.bound.add(node.name)
            self._mention_after("as", node.name, node.lineno)
        self._visit_all([node.type, *node.body])

    def _visit_capture(self, node) -> None:
        if node.name:
            self.scope.bound.add(node.name)
            width = len(node.name.encode("utf-8"))
            self._mention(node.name, node.end_lineno, node.end_col_offset - width)
        self._visit_all([getattr(node, "pattern", None)])

    visit_MatchAs = visit_MatchStar = _visit_capture


def _line_mentions(reader: _Reader) -> dict[tuple[str, int], _LineMentions]:
    found: dict[tuple[str, int], dict[int, bool]] = {}
    for mention in reader.mentions:
        encoded = mention.name.encode("utf-8")
        text = reader.lines[mention.line - 1 : mention.line]
        written = "".join(text).encode("utf-8")[mention.column :]
        # Older Pythons give names inside an f-string a position elsewhere.
        if not written.startswith(encoded) or not mention.scope.owns(mention.name):
            continue
        columns = found.setdefault((mention.name, mention.line), {})
        columns[mention.column] = mention.injectable
    return {
        (name, line): _LineMentions(
            total=_WORD.findall(reader.lines[line - 1]).count(name),
            own=len(columns),
            injectable=sum(columns.values()),
        )
        for (name, line), columns in found.items()
    }


@dataclass(frozen=True)
class NameMentions:
    lines: dict[tuple[str, int], _LineMentions]
    function_spans: tuple[tuple[int, int], ...]
    described: frozenset[int]

    def elsewhere(self, name: str, line: int, *, parameters: bool) -> bool:
        """``line`` spells ``name`` but cannot mean a definition outside.

        Every mention is a function's own variable, or the line is part of a
        docstring. With ``parameters`` false, a parameter of a module-level
        function does not count as its own: some frameworks fill it with the
        function of that name.
        """
        if line in self.described:
            return True
        mentions = self.lines.get((name, line))
        if mentions is None or mentions.own != mentions.total:
            return False
        return parameters or not mentions.injectable

    def inside_function(self, line: int) -> bool:
        return any(first < line <= last for first, last in self.function_spans)


def name_mentions(file_path: str) -> NameMentions | None:
    """None when the file cannot be read or parsed."""
    try:
        status = Path(file_path).stat()
    except OSError:
        return None
    return _name_mentions(str(file_path), status.st_mtime_ns, status.st_size)


@functools.lru_cache(maxsize=2048)
def _name_mentions(file_path: str, _mtime_ns: int, _size: int) -> NameMentions | None:
    source = read_text_no_symlink(file_path, max_bytes=_MAX_SOURCE_BYTES)
    if source is None:
        return None
    try:
        tree = ast.parse(source)
        reader = _Reader(source)
        reader.visit(tree)
    except (SyntaxError, ValueError, RecursionError):
        return None
    return NameMentions(
        _line_mentions(reader),
        tuple(reader.function_spans),
        frozenset() if _finds_names_at_run_time(tree) else frozenset(reader.described),
    )
