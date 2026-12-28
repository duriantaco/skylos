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
import io
import re
import tokenize
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from skylos.core.grep_verify_common import grep_file_cache
from skylos.core.safe_cache_io import read_text_no_symlink

_MAX_SOURCE_BYTES = 2_000_000
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_LINE_END = re.compile(r"\r\n|\r|\n")
_WORD = re.compile(r"\w+")
_TYPE_COMMENT = re.compile(r"#\s*type\s*:")
_EXAMPLE = re.compile(r"\s*(?:[rRuU]?(?:\"\"\"|'''))?\s*(?:>>>|\.\.\.)")
_OWNERS = frozenset({"function", "comprehension"})
_NAMESPACE_READS = frozenset(
    {"__doc__", "dir", "eval", "exec", "globals", "locals", "vars"}
)


@dataclass(slots=True)
class _Scope:
    parent: _Scope | None
    kind: str
    bound: set[str] = field(default_factory=set)
    outside: set[str] = field(default_factory=set)

    def owns(self, name: str) -> bool:
        """Whether ``name``, written in this scope, is a function's variable."""
        if self.kind == "class" and (name in self.bound or name in self.outside):
            return False
        scope: _Scope | None = self
        while scope is not None:
            if scope.kind in _OWNERS:
                if name in scope.outside:
                    return False
                if name in scope.bound:
                    return True
            scope = scope.parent
        return False


@dataclass(frozen=True, slots=True)
class _Mention:
    name: str
    line: int
    column: int
    scope: _Scope
    parameter: bool = False
    injectable: bool = False
    keyword: bool = False


@dataclass(frozen=True, slots=True)
class _LineMentions:
    total: int
    own: int
    injectable: bool
    parameter: bool
    keywords: int = 0


def _has_dynamic_namespace_node(nodes) -> bool:
    return any(
        (isinstance(node, ast.Name) and node.id in _NAMESPACE_READS)
        or (isinstance(node, ast.Call) and _calls_a_name_found_later(node))
        for root in nodes
        for node in ast.walk(root)
    )


def _calls_a_name_found_later(call: ast.Call) -> bool:
    """``getattr(module, name)`` and ``fire.Fire()``, which offers them all."""
    name = getattr(call.func, "attr", getattr(call.func, "id", None))
    if name == "getattr":
        return len(call.args) > 1 and not isinstance(call.args[1], ast.Constant)
    return name == "Fire" and not call.args and not call.keywords


class _Reader(ast.NodeVisitor):
    def __init__(self, source: str):
        self.lines = _LINE_END.split(source)
        self.scope = _Scope(None, "module")
        self.mentions: list[_Mention] = []
        self.function_spans: list[tuple[int, int]] = []
        self.described: set[int] = set()
        self.dynamic_namespace = False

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
        if node.id in _NAMESPACE_READS:
            self.dynamic_namespace = True
        if not isinstance(node.ctx, ast.Load):
            self.scope.bound.add(node.id)
        self._mention(node.id, node.lineno, node.col_offset)

    def visit_Call(self, node: ast.Call) -> None:
        if not self.dynamic_namespace and _calls_a_name_found_later(node):
            self.dynamic_namespace = True
        self.generic_visit(node)

    def visit_keyword(self, node: ast.keyword) -> None:
        if node.arg and node.lineno is not None and node.col_offset is not None:
            self._mention(node.arg, node.lineno, node.col_offset, keyword=True)
        self.visit(node.value)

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

    def _check_type_params(self, node) -> None:
        if self.dynamic_namespace:
            return
        type_params = getattr(node, "type_params", None)
        if type_params and _has_dynamic_namespace_node(type_params):
            self.dynamic_namespace = True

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
            self._check_type_params(node)
        injectable = named and self.scope.kind == "module"
        self.function_spans.append((node.lineno, node.end_lineno or node.lineno))
        self.scope = _Scope(self.scope, "function")
        for argument in every:
            self.scope.bound.add(argument.arg)
            self._mention(
                argument.arg,
                argument.lineno,
                argument.col_offset,
                parameter=True,
                injectable=injectable,
            )
        self._visit_all(node.body if named else [node.body])
        self.scope = self.scope.parent

    visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._bind_definition(node, "class")
        self._visit_all([*node.decorator_list, *node.bases, *node.keywords])
        self._check_type_params(node)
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


def _matched_line_mentions(
    text: str, mentions: list[_Mention]
) -> dict[str, _Mention | dict[int, _Mention]]:
    is_ascii = text.isascii()
    encoded = None if is_ascii else text.encode("utf-8")
    by_name: dict[str, _Mention | dict[int, _Mention]] = {}
    for mention in mentions:
        # Older Pythons give names inside an f-string a position elsewhere.
        matches_pos = (
            text.startswith(mention.name, mention.column)
            if is_ascii
            else encoded.startswith(mention.name.encode("utf-8"), mention.column)
        )
        if matches_pos:
            bucket = by_name.get(mention.name)
            if bucket is None:
                by_name[mention.name] = mention
            elif isinstance(bucket, _Mention):
                by_name[mention.name] = {bucket.column: bucket, mention.column: mention}
            else:
                bucket[mention.column] = mention
    return by_name


def _build_line_summary(
    columns: _Mention | dict[int, _Mention], total: int
) -> _LineMentions:
    if isinstance(columns, _Mention):
        mention = columns
        return _LineMentions(
            total=total,
            own=int(not mention.keyword),
            injectable=mention.injectable,
            parameter=mention.parameter,
            keywords=int(mention.keyword),
        )
    keywords = 0
    injectable = False
    parameter = False
    for mention in columns.values():
        keywords += mention.keyword
        injectable = injectable or mention.injectable
        parameter = parameter or mention.parameter
    return _LineMentions(
        total=total,
        own=len(columns) - keywords,
        injectable=injectable,
        parameter=parameter,
        keywords=keywords,
    )


def _add_line_mentions(
    found: dict[tuple[str, int], _LineMentions],
    line: int,
    text: str,
    mentions: list[_Mention],
) -> None:
    by_name = _matched_line_mentions(text, mentions)
    if not by_name:
        return
    found_words = _WORD.findall(text)
    if len(by_name) <= 2:
        for name, columns in by_name.items():
            found[name, line] = _build_line_summary(columns, found_words.count(name))
        return
    words = Counter(found_words)
    for name, columns in by_name.items():
        found[name, line] = _build_line_summary(columns, words[name])


def _comment_columns(
    lines: list[str], by_line: dict[int, list[_Mention]]
) -> dict[int, int]:
    """Tokenize only if a possible trailing comment repeats a local name."""
    candidates = set()
    for line, mentions in by_line.items():
        text = lines[line - 1]
        if "#" in text:
            words = set(_WORD.findall(text.partition("#")[2]))
            if any(not m.keyword and m.name in words for m in mentions):
                candidates.add(line)
    if not candidates:
        return {}

    columns = {}
    try:
        for token in tokenize.generate_tokens(io.StringIO("\n".join(lines)).readline):
            if token.type == tokenize.ERRORTOKEN:
                return {}
            if token.type == tokenize.COMMENT and not _TYPE_COMMENT.match(token.string):
                line, column = token.start
                if line in candidates:
                    columns[line] = column
    except (tokenize.TokenError, SyntaxError, UnicodeError):
        return {}
    return columns


def _line_mentions(reader: _Reader) -> dict[tuple[str, int], _LineMentions]:
    by_line: dict[int, list[_Mention]] = defaultdict(list)
    owns_cache: dict[tuple[int, str], bool] = {}
    owned: bool | None
    for mention in reader.mentions:
        scope = mention.scope
        name = mention.name
        if mention.keyword:
            owned = True
        elif scope.kind in _OWNERS and name in scope.bound:
            owned = name not in scope.outside
        else:
            cache_key = (id(scope), name)
            owned = owns_cache.get(cache_key)
            if owned is None:
                owned = scope.owns(name)
                owns_cache[cache_key] = owned
        if owned:
            by_line[mention.line].append(mention)

    comments = _comment_columns(reader.lines, by_line)
    found: dict[tuple[str, int], _LineMentions] = {}
    for line, mentions in by_line.items():
        text = reader.lines[line - 1][: comments.get(line)]
        _add_line_mentions(found, line, text, mentions)
    return found


@dataclass(frozen=True)
class NameMentions:
    lines: dict[tuple[str, int], _LineMentions]
    function_spans: tuple[tuple[int, int], ...]
    described: frozenset[int]
    dynamic_namespace: bool = False

    def elsewhere(
        self,
        name: str,
        line: int,
        *,
        parameters: bool,
        reads_signatures: bool = False,
        keywords: bool = False,
    ) -> bool:
        """``line`` spells ``name`` but cannot mean a definition outside.

        Every mention is a function's own variable, or the line is part of a
        docstring. With ``parameters`` false, a parameter of a module-level
        function does not count as its own: some frameworks fill it with the
        function of that name. Signature readers can supply arguments to
        any callable, including bound methods and nested functions.
        With ``keywords`` true and no runtime name lookup, call keyword
        argument names also do not count as external references.
        """
        if line in self.described:
            return True
        mentions = self.lines.get((name, line))
        if mentions is None:
            return False
        allow_keywords = keywords and not self.dynamic_namespace
        explained = mentions.own + (mentions.keywords if allow_keywords else 0)
        if explained != mentions.total:
            return False
        if reads_signatures and mentions.parameter:
            return False
        return parameters or not mentions.injectable

    def inside_function(self, line: int) -> bool:
        return any(first < line <= last for first, last in self.function_spans)


@grep_file_cache(maxsize=2048)
def name_mentions(file_path: str) -> NameMentions | None:
    """None when the file cannot be read or parsed."""
    source = read_text_no_symlink(file_path, max_bytes=_MAX_SOURCE_BYTES)
    if source is None:
        return None
    try:
        tree = ast.parse(source)
        reader = _Reader(source)
        reader.visit(tree)
    except (SyntaxError, ValueError, RecursionError):
        return None
    dynamic = reader.dynamic_namespace
    return NameMentions(
        _line_mentions(reader),
        tuple(reader.function_spans),
        frozenset() if dynamic else frozenset(reader.described),
        dynamic_namespace=dynamic,
    )
