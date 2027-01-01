"""What a Kotlin name stands for: its declaration, its scope and its origin."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass

from skylos.visitors.languages.kotlin._forms import branch_end, loop_names
from skylos.visitors.languages.kotlin._lex import KotlinSource
from skylos.visitors.languages.kotlin._syntax import (
    GENERIC,
    IDENT,
    IDENT_RE,
    Span,
    expression_tail_end,
    function_body,
    matching_open,
    skip_space,
    split_top_level,
)

CLASS_RE = re.compile(rf"\b(?:class|object|interface)\s+(?P<name>{IDENT})")
FUN_RE = re.compile(
    rf"\bfun\s+(?:{GENERIC}\s*)?"
    rf"(?:(?P<receiver>{IDENT}(?:\s*\.\s*{IDENT})*)(?:{GENERIC})?\??\s*\.\s*)?"
    rf"(?P<name>{IDENT})\s*\("
)
FIELD_RE = re.compile(
    rf"\b(?:val|var)\s+(?P<name>{IDENT})\s*(?::\s*(?P<type>[\w.]+))?\s*(?:=\s*(?P<ctor>[A-Z][\w.]*)\s*[(<])?"
)
PARAM_RE = re.compile(
    rf"^\s*(?P<annotations>(?:@[^\s(@]+(?:\([^)]*\))?\s*)*)"
    rf"(?:(?:private|public|internal|protected|override|vararg|val|var|crossinline|noinline)\s+)*"
    rf"(?P<name>{IDENT})\s*:\s*(?P<type>.+?)\s*(?:=.*)?$",
    re.DOTALL,
)
ANNOTATION_NAME_RE = re.compile(r"@(?:[A-Za-z_]\w*:)?(?P<name>[A-Za-z_][\w.]*)")

_IMPORT_RE = re.compile(
    r"(?m)^\s*import\s+(?P<path>[\w.`]+)(?P<star>\*)?(?:\s+as\s+(?P<alias>[\w`]+))?"
)
_ALIAS_RE = re.compile(rf"\btypealias\s+(?P<name>{IDENT})")
_ENUM_RE = re.compile(rf"\benum\s+class\s+(?P<name>{IDENT})")
_OBJECT_BODY_RE = re.compile(
    rf"(?P<companion>\bcompanion\s+)?\bobject\b\s*(?:{IDENT}\s*)?(?::[^{{}}=]*)?\{{"
)
_LAMBDA_HEAD_RE = re.compile(r"\s*([^{}\n]+?)\s*->")
_ANONYMOUS_FUN_RE = re.compile(r"\bfun\s*\(")
_CATCH_RE = re.compile(rf"\bcatch\s*\(\s*(?P<name>{IDENT})\s*:")
_LOOP_RE = re.compile(r"\bfor\s*\(")
_DESTRUCTURED_RE = re.compile(r"\b(?:val|var)\s*\(([^()]*)\)")
_INITIALIZER_RE = re.compile(rf"(?P<kind>val|var)\s+{IDENT}\s*(?::[^=\n]+?)?\s*=(?!=)")
_GETTER_RE = re.compile(r"\s*get\s*\(\s*\)\s*(?::[^={]+)?[={]")
_MODIFIERS_RE = re.compile(r"(?:\b[a-z]+\s+)*$")
_ASSIGNMENT_RE = re.compile(
    rf"(?P<open>[(\[{{])|(?P<close>[)\]}}])"
    rf"|(?<![\w.@])(?:this\s*\.\s*)?(?P<name>{IDENT})\s*[-+*/%]?=(?![=>])"
)
_DECLARED_RE = re.compile(r"\b(?:val|var)\s+$")
_VALUE_END_RE = re.compile(r"[ \t]*(?:[\n;}]|$)")
_NOTHING_FUN_RE = re.compile(
    r"\bfun\s+(?P<name>\w+)\s*\([^()]*\)\s*:\s*Nothing\b(?!\s*\?)"
)
_NEVER_RETURNS = frozenset({"error", "exitProcess", "TODO"})
_OVERRIDABLE = frozenset({"open", "abstract", "override", "lateinit"})
_STDLIB = "kotlin."
_DEFAULT_PACKAGES = (_STDLIB, "java.lang.")


@dataclass
class Param:
    name: str
    type: str
    annotations: set[str]


@dataclass(frozen=True)
class Binding:
    """A declared name, where it is visible and where its ``val``/``var`` is."""

    start: int
    end: int
    type: str | None = None
    declared_at: int | None = None
    member: bool = False


@dataclass(frozen=True)
class Initializer:
    value: Span
    private: bool


def parse_param(text: str) -> Param | None:
    match = PARAM_RE.match(text.strip())
    if not match:
        return None
    annotations = {
        item.group("name").split(".")[-1]
        for item in ANNOTATION_NAME_RE.finditer(match.group("annotations") or "")
    }
    return Param(
        name=match.group("name").strip("`"),
        type=match.group("type").strip(),
        annotations=annotations,
    )


def _parameter_groups(text: str) -> list[list[Param]]:
    """The names each parameter declares; a destructured one declares several."""
    groups = []
    for part in split_top_level(text):
        part = part.strip()
        pieces = [part]
        if part.startswith("("):
            pieces = split_top_level(part[1 : part.rfind(")")])
        group = [
            parse_param(piece) or Param(piece.strip().strip("`"), "", set())
            for piece in pieces
        ]
        if not all(IDENT_RE.fullmatch(param.name) for param in group):
            return []
        groups.append(group)
    return groups


class Imports:
    def __init__(self, code: str) -> None:
        self.bindings: dict[str, str] = {}
        self.packages: set[str] = set()
        for match in _IMPORT_RE.finditer(code):
            path = match.group("path").replace("`", "")
            if path.endswith("."):
                if match.group("star"):
                    self.packages.add(path)
                continue
            bound = match.group("alias") or path.rpartition(".")[2]
            self.bindings[bound.strip("`")] = path

    def reach(self, prefix: str) -> bool:
        """Whether anything from below ``prefix`` is imported."""
        return any(
            path.startswith(prefix)
            for path in (*self.bindings.values(), *self.packages)
        )


class _Blocks:
    """Brace blocks with a fast innermost lookup."""

    def __init__(self, lexed: KotlinSource) -> None:
        self.spans = [
            (index, lexed.close_of(index))
            for index, char in enumerate(lexed.code)
            if char == "{" and lexed.close_of(index) != -1
        ]
        self._starts = [start for start, _ in self.spans]
        self._parents: list[int] = []
        open_blocks: list[int] = []
        for index, (start, _) in enumerate(self.spans):
            while open_blocks and self.spans[open_blocks[-1]][1] < start:
                open_blocks.pop()
            self._parents.append(open_blocks[-1] if open_blocks else -1)
            open_blocks.append(index)

    def around(self, position: int) -> Iterable[Span]:
        index = bisect_right(self._starts, position - 1) - 1
        while index != -1:
            if self.spans[index][1] > position:
                yield self.spans[index]
            index = self._parents[index]


class Bindings:
    """Every lexical binding in a file, with the range where it is visible."""

    def __init__(
        self,
        lexed: KotlinSource,
        bodies: list[Span],
        params: list[tuple[Param, Span]],
    ) -> None:
        self.lexed = lexed
        self.names: dict[str, list[Binding]] = {}
        self._blocks = _Blocks(lexed)
        self._bodies = {start: (start, end) for start, end in bodies if end > start}
        self._companions: set[int] = set()
        for match in _OBJECT_BODY_RE.finditer(lexed.code):
            brace = match.end() - 1
            if match.group("companion"):
                self._companions.add(brace)
            else:
                self._bodies.setdefault(brace, (brace, lexed.close_of(brace)))
        self._headers = self._class_headers(bodies)
        self.parameters: dict[int, list[list[Param]]] = {}
        for param, (start, end) in params:
            self._add(param.name, Binding(start, end, param.type))
        self._add_declarations()
        self._add_lambda_parameters()
        self._add_anonymous_functions()
        self._add_loop_names()
        self._add_catch_names()

    def visible(
        self, name: str, position: int, *, members_only: bool = False
    ) -> Binding | None:
        """Return the innermost binding of ``name`` at ``position``."""
        found = [
            binding
            for binding in self.names.get(name, ())
            if binding.start <= position < binding.end
            and (binding.member or not members_only)
        ]
        return max(found, key=lambda item: (item.start, -item.end), default=None)

    def member(self, owner: Span, name: str) -> Binding | None:
        """Return the only member called ``name`` declared inside ``owner``."""
        found = [
            binding
            for binding in self.names.get(name, ())
            if binding.member
            and binding.declared_at is not None
            and owner[0] < binding.declared_at < owner[1]
        ]
        return found[0] if len(found) == 1 else None

    def initializer(self, binding: Binding) -> Initializer | None:
        """Return the value of a ``val`` that nothing can replace."""
        if binding.declared_at is None:
            return None
        code = self.lexed.code
        match = _INITIALIZER_RE.match(code, binding.declared_at)
        if not match or match.group("kind") != "val":
            return None
        line_start = max(0, binding.declared_at - 80)
        modifiers = _MODIFIERS_RE.search(code[line_start : binding.declared_at])
        words = set(modifiers.group(0).split())
        if words & _OVERRIDABLE:
            return None
        end = expression_tail_end(code, match.end(), len(code))
        if _GETTER_RE.match(code, end):
            return None
        return Initializer((match.end(), end), "private" in words or not binding.member)

    def _add(self, name: str, binding: Binding) -> None:
        self.names.setdefault(name.strip("`"), []).append(binding)

    def _class_headers(self, bodies: list[Span]) -> list[tuple[int, int, Span]]:
        code = self.lexed.code
        headers = []
        for match, body in zip(CLASS_RE.finditer(code), bodies):
            header_end = body[0]
            if header_end == match.start():
                header_end = code.find("\n", match.end())
                if header_end == -1:
                    header_end = len(code)
                opening = code.find("(", match.end(), header_end)
                if opening != -1:
                    header_end = max(header_end, self.lexed.close_of(opening) + 1)
            headers.append((match.start(), header_end, body))
        return headers

    def _declare(self, name: str, position: int, type_name: str | None = None) -> None:
        for keyword, header_end, body in reversed(self._headers):
            if keyword < position < header_end:
                if body[1] > body[0]:
                    self._add(name, Binding(*body, type_name))
                return
        start, end = next(
            iter(self._blocks.around(position)), (0, len(self.lexed.code))
        )
        member = start in self._bodies or start in self._companions or start == 0
        if start in self._companions:
            start, end = self._enclosing_body(position, (start, end))
        elif not member:
            start = position
        self._add(name, Binding(start, end, type_name, position, member))

    def _enclosing_body(self, position: int, fallback: Span) -> Span:
        for block in self._blocks.around(position):
            if block[0] in self._bodies and block[0] not in self._companions:
                return block
        return fallback

    def _add_declarations(self) -> None:
        code = self.lexed.code
        for match in FIELD_RE.finditer(code):
            self._declare(
                match.group("name"),
                match.start(),
                match.group("type") or match.group("ctor"),
            )
        for match in _DESTRUCTURED_RE.finditer(code):
            for name in match.group(1).split(","):
                name = name.split(":", 1)[0].strip()
                if IDENT_RE.fullmatch(name):
                    self._declare(name, match.start())

    def _add_lambda_parameters(self) -> None:
        for start, end in self._blocks.spans:
            match = _LAMBDA_HEAD_RE.match(self.lexed.code, start + 1, end)
            if match and not self._is_when_block(start):
                self._add_parameters(match.group(1), (start, end))

    def _add_anonymous_functions(self) -> None:
        for match in _ANONYMOUS_FUN_RE.finditer(self.lexed.code):
            closing = self.lexed.close_of(match.end() - 1)
            body = function_body(self.lexed, closing + 1) if closing != -1 else None
            if body is not None:
                text = self.lexed.code[match.end() : closing]
                self._add_parameters(text, (body[0] - 1, body[1]))

    def _add_parameters(self, text: str, body: Span) -> None:
        if re.search(r"\b(?:val|var)\b", text):
            return
        groups = _parameter_groups(text.strip())
        self.parameters[body[0]] = groups
        for param in (param for group in groups for param in group):
            self._add(param.name, Binding(*body, param.type or None))

    def _is_when_block(self, brace: int) -> bool:
        code = self.lexed.code
        window = max(0, brace - 400)
        before = code[window:brace].rstrip()
        if before.endswith(")"):
            opening = matching_open(code, window + len(before) - 1)
            before = code[max(0, opening - 40) : max(0, opening)].rstrip()
        return before.endswith("when")

    def _add_loop_names(self) -> None:
        code = self.lexed.code
        for match in _LOOP_RE.finditer(code):
            closing = self.lexed.close_of(match.end() - 1)
            if closing == -1:
                continue
            body = skip_space(code, closing + 1)
            end = branch_end(self.lexed, body, len(code))
            for name in loop_names(code, (match.end(), closing))[0]:
                self._add(name, Binding(body, end))

    def _add_catch_names(self) -> None:
        for match in _CATCH_RE.finditer(self.lexed.code):
            opening = self.lexed.code.find("{", match.end())
            if opening != -1:
                closing = self.lexed.close_of(opening)
                self._add(match.group("name"), Binding(opening, closing))


class Assignments:
    """Where existing names get a new value that is not a plain literal."""

    def __init__(self, lexed: KotlinSource) -> None:
        self.names: dict[str, list[int]] = {}
        brackets: list[str] = []
        for match in _ASSIGNMENT_RE.finditer(lexed.code):
            if match.group("open"):
                brackets.append(match.group("open"))
            elif match.group("close"):
                del brackets[-1:]
            elif brackets[-1:] in ([], ["{"]) and not self._is_harmless(lexed, match):
                name = match.group("name").strip("`")
                self.names.setdefault(name, []).append(match.start())

    def between(self, start: int, end: int) -> set[str]:
        return {
            name
            for name, positions in self.names.items()
            if any(start <= position < end for position in positions)
        }

    @staticmethod
    def _is_harmless(lexed: KotlinSource, match: re.Match) -> bool:
        before = lexed.code[max(0, match.start() - 40) : match.start()]
        if _DECLARED_RE.search(before):
            return True
        literal = lexed.string_at(skip_space(lexed.code, match.end()))
        return (
            literal is not None
            and literal.is_constant
            and _VALUE_END_RE.match(lexed.code, literal.end) is not None
        )


class Origins:
    """Decides whether a name is the standard library's or the project's own."""

    def __init__(self, code: str, imports: Imports, bindings: Bindings) -> None:
        self.imports = imports
        self.bindings = bindings
        self.functions = {
            match.group("name").strip("`") for match in FUN_RE.finditer(code)
        }
        self.types = {
            match.group("name").strip("`")
            for pattern in (CLASS_RE, _ALIAS_RE)
            for match in pattern.finditer(code)
        }
        self._enums = [
            match.group("name").strip("`") for match in _ENUM_RE.finditer(code)
        ]
        self._never_returns = {
            match.group("name") for match in _NOTHING_FUN_RE.finditer(code)
        }
        self._declared_classes = [
            match.group("name").strip("`") for match in CLASS_RE.finditer(code)
        ]

    def is_shadowed(self, name: str, position: int) -> bool:
        return self.bindings.visible(name, position) is not None

    def is_library_function(self, name: str, position: int) -> bool:
        return (
            name not in self.functions
            and name not in self.types
            and self.imports.bindings.get(name, _STDLIB).startswith(_STDLIB)
            and not self.is_shadowed(name, position)
        )

    def is_library_member(self, name: str) -> bool:
        origin = self.imports.bindings.get(name, _STDLIB)
        return name not in self.functions and origin.startswith(_STDLIB)

    def never_returns(self, name: str, position: int) -> bool:
        if name in _NEVER_RETURNS:
            return self.is_library_function(name, position)
        return name in self._never_returns and not self.is_shadowed(name, position)

    def is_library_type(self, name: str, packages: tuple[str, ...] = ()) -> bool:
        """Whether ``name`` is imported from ``packages`` or visible by default."""
        if name in self.types:
            return False
        path = self.imports.bindings.get(name)
        if path is not None:
            return path.startswith(packages + _DEFAULT_PACKAGES)
        return not packages or any(
            package.startswith(packages) for package in self.imports.packages
        )

    def is_enum(self, name: str) -> bool:
        return (
            name in self._enums
            and self._declared_classes.count(name) == 1
            and name not in self.imports.bindings
            and "valueOf" not in self.functions
        )
