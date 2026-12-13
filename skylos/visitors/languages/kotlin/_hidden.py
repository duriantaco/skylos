"""Kotlin declarations that nothing outside their file or module can use.

``private`` properties are only visible in their file and ``internal`` code only
in its module. A declaration is left out whenever something other than a
mention of its name can use it: an annotation, a supertype, generated methods,
reflection, or an initializer that does more than build a value.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from skylos.visitors.languages.java.annotations import INERT_ANNOTATIONS
from skylos.visitors.languages.kotlin._lex import KotlinSource
from skylos.visitors.languages.kotlin._syntax import (
    GENERIC,
    IDENT,
    Span,
    body_brace,
    expression_tail_end,
    skip_space,
    split_spans,
    top_tokens,
)

_ARGUMENTS = r"\((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*\)"
_ANNOTATION = (
    rf"@(?:\w+:)?(?:\[[^\]]*\]|[A-Za-z_][\w.]*(?:{GENERIC})?(?:{_ARGUMENTS})?)\s*"
)
ANNOTATION_PREFIX = rf"(?P<annotations>(?:{_ANNOTATION})*)"
_ANNOTATION_NAME_RE = re.compile(r"@(?:\w+:)?(?P<name>[A-Za-z_][\w.]*)")
_ANNOTATION_LIST_RE = re.compile(r"@(?:\w+:)?\[(?P<items>[^\]]*)\]")
_LISTED_NAME_RE = re.compile(r"(?<![\w.(,])(?P<name>[A-Z]\w*)")
_PROPERTY_MODIFIER = r"(?:private|internal|const|lateinit|final)"
_PROPERTY = (
    rf"{ANNOTATION_PREFIX}(?P<mods>(?:{_PROPERTY_MODIFIER}\s+)+)(?:val|var)\s+"
    rf"(?:{GENERIC}\s*)?(?:{IDENT}(?:{GENERIC})?\??\s*\.\s*)?(?P<name>{IDENT})"
)
_PROPERTY_RE = re.compile(rf"(?m)^[ \t]*{_PROPERTY}")
_PARAMETER_PROPERTY_RE = re.compile(rf"\s*{_PROPERTY}\s*:")
_CONSTRUCTOR_RE = re.compile(
    rf"\s*(?:{GENERIC})?\s*(?:{_ANNOTATION})*"
    r"(?:(?:private|internal|protected|public)\s+)?(?:constructor\s*)?\("
)
_NATIVE_RE = re.compile(r"\bexternal\s+(?:[a-z]+\s+)*fun\b")
# These classes are created by a container that only looks at constructor types.
_INJECTED_CLASSES = frozenset(
    """
    Component Configuration Controller HiltViewModel Named Repository RestController
    Service Singleton
    """.split()
)
_READ_AS_A_WHOLE = frozenset({"annotation", "data", "value", "inline"})
_USED_WITHOUT_NAME = frozenset(
    """
    abstract actual companion expect external open operator override
    """.split()
)
_REFLECTED_NAMES = frozenset({"serialVersionUID"})
_UNUSED_ON_PURPOSE_RE = re.compile(r"_|.*(?:unused|ignored)", re.IGNORECASE)
_CALL_RE = re.compile(rf"(?P<name>{IDENT})\s*(?:{GENERIC}\s*)?(?P<open>[({{])|\{{")
_CONTROL_WORDS = frozenset(
    {"catch", "do", "else", "finally", "for", "if", "try", "when", "while"}
)
_LOGGER_CALLS = frozenset({"getLogger", "logger"})
_PURE_CALLS = frozenset(
    """
    arrayListOf arrayOf booleanArrayOf byteArrayOf charArrayOf doubleArrayOf emptyArray
    emptyList emptyMap emptySequence emptySet floatArrayOf hashMapOf hashSetOf intArrayOf
    linkedMapOf linkedSetOf listOf listOfNotNull longArrayOf lowercase mapOf maxOf minOf
    mutableListOf mutableMapOf mutableSetOf sequenceOf setOf sortedMapOf sortedSetOf
    toByteArray toDouble toInt toList toLong toMap toRegex toSet trim trimIndent
    trimMargin uppercase
    """.split()
)
_PLAIN_NAME_RE = re.compile(r"(?<![\w.:`])(?P<name>[a-z_]\w*)(?!\s*=(?!=))(?!\s*[({])")
_LITERAL_WORDS = frozenset({"true", "false", "null", "to"})
_LAMBDA_OPENERS = frozenset("=(,>")
_LAZY_RE = re.compile(r"lazy\b")
_SUPERTYPE_RE = re.compile(r"\s*:")
_TEST_SOURCES_RE = re.compile(r"/src/(?:test\w*|\w*Test\w*)/|/test/")
_BUILD_SOURCES_RE = re.compile(r"/(?:buildSrc|build-logic|build-plugins)/")


@dataclass(frozen=True)
class TypeShape:
    """A class with the places of its constructor and body, (-1, -1) when absent."""

    name: str
    modifiers: frozenset[str]
    annotations: frozenset[str]
    constructor: Span
    header_end: int
    body: Span

    def is_read_as_a_whole(self) -> bool:
        """Whether generated code or a framework reads properties by reflection."""
        return bool(self.annotations - _INJECTED_CLASSES - INERT_ANNOTATIONS)


@dataclass(frozen=True)
class HiddenProperty:
    name: str
    owner: str | None
    offset: int


def annotation_names(text: str | None) -> frozenset[str]:
    """Names of annotations, also of those in a list such as ``@[Inject Named]``."""
    if not text:
        return frozenset()
    listed = [
        name
        for items in _ANNOTATION_LIST_RE.finditer(text)
        for name in _LISTED_NAME_RE.findall(items.group("items"))
    ]
    single = [name.split(".")[-1] for name in _ANNOTATION_NAME_RE.findall(text)]
    return frozenset(listed + single)


def type_shape(lexed: KotlinSource, match: re.Match) -> TypeShape:
    """Read the class whose header ``match`` found, up to its name."""
    code = lexed.code
    end = match.end()
    constructor = (-1, -1)
    opening = _CONSTRUCTOR_RE.match(code, end)
    closing = lexed.close_of(opening.end() - 1) if opening else -1
    if opening and closing != -1:
        constructor = (opening.end(), closing)
        end = closing + 1
    brace = body_brace(code, end)
    return TypeShape(
        name=match.group("name").strip("`"),
        modifiers=frozenset(match.group("mods").split()),
        annotations=annotation_names(match.group("annotations")),
        constructor=constructor,
        header_end=end,
        body=(brace + 1, lexed.close_of(brace)) if brace != -1 else (-1, -1),
    )


class HiddenDeclarations:
    """Finds the declarations of one file that need a mention to be used."""

    def __init__(
        self, file_path: str, lexed: KotlinSource, types: list[TypeShape]
    ) -> None:
        self.lexed = lexed
        self.types = types
        path = file_path.replace("\\", "/")
        self.is_script = path.lower().endswith(".kts")
        self.is_open_module = bool(
            self.is_script
            or _TEST_SOURCES_RE.search(path)
            or _BUILD_SOURCES_RE.search(path)
        )
        self.quoted = {literal.literal_text for literal in lexed.strings}

    def properties(self) -> Iterator[HiddenProperty]:
        if self.is_script or _NATIVE_RE.search(self.lexed.code):
            return
        yield from self._body_properties()
        if not self.is_open_module:
            for shape in self.types:
                yield from self._constructor_properties(shape)

    def _body_properties(self) -> Iterator[HiddenProperty]:
        for match in _PROPERTY_RE.finditer(self.lexed.code):
            offset = match.start("name")
            if self._is_parameter(offset) or not self._can_be_unused(match):
                continue
            owner = self._owner(offset)
            if owner is not None and owner.is_read_as_a_whole():
                continue
            if self._only_builds_a_value(match.end()):
                name = match.group("name").strip("`")
                yield HiddenProperty(name, owner.name if owner else None, offset)

    def is_internal_type(self, shape: TypeShape) -> bool:
        """Whether only a mention in the module can use an ``internal`` class."""
        members = self.lexed.code[slice(*shape.body)] if shape.body[0] != -1 else ""
        return (
            self._is_hidden_in_module(shape.modifiers, shape.annotations)
            and not _SUPERTYPE_RE.match(self.lexed.code, shape.header_end)
            and not annotation_names(members) - INERT_ANNOTATIONS
            and shape.name not in self.quoted
        )

    def is_internal_function(self, match: re.Match) -> bool:
        """Whether only a mention in the module can use an ``internal`` function."""
        modifiers = frozenset(match.group("mods").split())
        annotations = annotation_names(match.group("annotations"))
        return (
            self._is_hidden_in_module(modifiers, annotations)
            and match.group("receiver") != "Application"
            and match.group("name").strip("`") not in self.quoted
        )

    def _is_hidden_in_module(
        self, modifiers: frozenset[str], annotations: frozenset[str]
    ) -> bool:
        return (
            "internal" in modifiers
            and not self.is_open_module
            and not modifiers & _USED_WITHOUT_NAME
            and not annotations - {"OptIn"}
        )

    def _constructor_properties(self, shape: TypeShape) -> Iterator[HiddenProperty]:
        if shape.modifiers & _READ_AS_A_WHOLE or shape.is_read_as_a_whole():
            return
        for start, end in split_spans(self.lexed.code, *shape.constructor):
            match = _PARAMETER_PROPERTY_RE.match(self.lexed.code, start, end)
            if (
                match
                and "private" in match.group("mods").split()
                and self._can_be_unused(match)
            ):
                name = match.group("name").strip("`")
                yield HiddenProperty(name, shape.name, match.start("name"))

    def _is_parameter(self, offset: int) -> bool:
        return any(
            shape.constructor[0] <= offset < shape.constructor[1]
            for shape in self.types
        )

    def _can_be_unused(self, match: re.Match) -> bool:
        name = match.group("name").strip("`")
        modifiers = match.group("mods").split()
        hidden = "private" in modifiers or (
            "internal" in modifiers and not self.is_open_module
        )
        return (
            hidden
            and not match.group("annotations")
            and name not in _REFLECTED_NAMES
            and name not in self.quoted
            and not _UNUSED_ON_PURPOSE_RE.match(name)
        )

    def _owner(self, offset: int) -> TypeShape | None:
        around = [
            shape for shape in self.types if shape.body[0] <= offset < shape.body[1]
        ]
        return max(around, key=lambda shape: shape.body[0], default=None)

    def _only_builds_a_value(self, position: int) -> bool:
        """Whether a property can go away without changing what the program does."""
        code = self.lexed.code
        for offset, token in top_tokens(self.lexed, position, len(code)):
            if token == "=":
                return self._is_pure(offset + 1, self._end_of_value(offset + 1))
            if token == "by":
                start = skip_space(code, offset + len("by"))
                return _LAZY_RE.match(code, start) is not None
            if token in {"}", ";", "get"}:
                return True
            if token == "\n":
                following = code[skip_space(code, offset) :][:3]
                if not following.startswith(("=", "by ")):
                    return True
        return True

    def _end_of_value(self, start: int) -> int:
        return expression_tail_end(self.lexed.code, start, len(self.lexed.code))

    def _is_pure(self, start: int, end: int) -> bool:
        """Whether an expression only builds a value from constants."""
        while call := _CALL_RE.search(self.lexed.code, start, end):
            start = self._after_pure_call(call)
            if start == -1:
                return False
        return True

    def _after_pure_call(self, call: re.Match) -> int:
        """Where to read on, past code that does not run now; -1 for an effect."""
        opening = call.end() - 1
        closing = self.lexed.close_of(opening)
        name = call.group("name")
        if name is None:
            before = self.lexed.code[:opening].rstrip()[-1:]
            return closing if before in _LAMBDA_OPENERS else call.end()
        if name in _LOGGER_CALLS:
            return closing
        if name[:1].isupper():
            if call.group("open") == "{":
                return closing
            return -1 if self._uses_other_objects(opening + 1, closing) else call.end()
        return call.end() if name in _PURE_CALLS | _CONTROL_WORDS else -1

    def _uses_other_objects(self, start: int, end: int) -> bool:
        """Whether a constructor gets an object that it could register itself with."""
        return any(
            match.group("name") not in _LITERAL_WORDS
            for match in _PLAIN_NAME_RE.finditer(self.lexed.code, start, end)
        )
