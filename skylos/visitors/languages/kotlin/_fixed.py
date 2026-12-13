"""Values the program itself spells out: literals and read-only collections."""

from __future__ import annotations

import re

from skylos.visitors.languages.kotlin._lex import KotlinSource
from skylos.visitors.languages.kotlin._names import Binding, Initializer, Origins
from skylos.visitors.languages.kotlin._syntax import (
    GENERIC,
    IDENT,
    Span,
    split_operator,
    split_spans,
    trim,
)

_MAX_DEPTH = 8
_ELEMENTS = -1
_READ_ONLY = frozenset({"setOf", "listOf", "emptySet", "emptyList"})
_MUTABLE = frozenset(
    {
        "arrayOf",
        "arrayListOf",
        "hashSetOf",
        "linkedSetOf",
        "mutableListOf",
        "mutableSetOf",
        "sortedSetOf",
    }
)
_READ_ONLY_MAPS = frozenset({"mapOf", "emptyMap"})
_MUTABLE_MAPS = frozenset({"hashMapOf", "linkedMapOf", "mutableMapOf", "sortedMapOf"})
_FACTORY_RE = re.compile(rf"(?P<name>[a-zA-Z]+)\s*(?:{GENERIC})?\s*\(")
_LITERAL_RE = re.compile(r"true|false|null|-?\s*\d[\w.]*|'[^']*'")
_REFERENCE_RE = re.compile(rf"(?:(?P<owner>{IDENT})\s*\.\s*)?(?P<name>{IDENT})")
_COPY_RE = re.compile(r"\s*\.\s*(?:toSet|toList)\s*\(\s*\)$")
_KEYS_RE = re.compile(r"\s*\.\s*keys$")
_CAST_RE = re.compile(r"\s*\)?\s*as\b")
_READ_RE = re.compile(
    r"\s*(?:\?\s*)?\.\s*(?:(?:contains|containsKey|containsValue|find|first|"
    r"firstOrNull|get|getOrDefault|getValue|isEmpty|isNotEmpty|joinToString)\s*[({]"
    r"|(?:indices|size)\b)"
    r"|\s*\[[^\[\]]*\](?!\s*[-+*/%]?=(?!=))"
)
_MEMBERSHIP_RE = re.compile(r"(?:^|[^\w.])in\s+$")
_ACCESS_RE = re.compile(r"\s*(?:\?\s*\.|\.|!!|\[)")


class FixedValues:
    """Proves from declarations alone that a value is written in the program.

    ``var``, overridable, computed and unresolved names are never fixed. A
    mutable collection counts only when every mention in the file reads it.
    """

    def __init__(self, lexed: KotlinSource, origins: Origins, classes: list) -> None:
        self.lexed = lexed
        self.origins = origins
        self.bindings = origins.bindings
        self._known: dict[tuple[int, int, int], bool] = {}
        self._mentioned: dict[str, list[int]] = {}
        self.class_spans: dict[str, list[Span]] = {}
        for item in classes:
            self.class_spans.setdefault(item.name, []).append((item.start, item.end))

    def is_scalar(self, start: int, end: int, depth: int = 0) -> bool:
        code = self.lexed.code
        start, end = self.unwrap(start, end)
        text = code[start:end]
        if depth > _MAX_DEPTH:
            return False
        if _LITERAL_RE.fullmatch(text):
            return True
        literal = self.lexed.string_at(start)
        if literal is not None and literal.end == end:
            return all(self.is_scalar(*span, depth + 1) for span in literal.exprs)
        parts = split_operator(self.lexed, start, end, "+")
        if len(parts) > 1:
            return all(self.is_scalar(*part, depth + 1) for part in parts)
        initializer = self._initializer(start, end)
        return initializer is not None and self.is_scalar(*initializer.value, depth + 1)

    def is_collection(self, start: int, end: int, depth: int = 0) -> bool:
        """Whether every element (or map key) is fixed."""
        known = self._known.get((start, end, _ELEMENTS))
        if known is None:
            known = self._is_collection(start, end, depth)
            self._known[start, end, _ELEMENTS] = known
        return known

    def _is_collection(self, start: int, end: int, depth: int) -> bool:
        start, end = self.unwrap(start, end)
        if start >= end or depth > _MAX_DEPTH:
            return False
        copied = _COPY_RE.search(self.lexed.code, start, end)
        if copied:
            return self.is_collection(start, copied.start(), depth + 1)
        keys = _KEYS_RE.search(self.lexed.code, start, end)
        if keys:
            return self._is_map(start, keys.start(), 0, depth + 1)
        elements = self._arguments(start, end, _READ_ONLY | _MUTABLE)
        if elements is not None:
            return all(self.is_scalar(*span, depth + 1) for span in elements)
        if self._is_map(start, end, 0, depth + 1):
            return True
        initializer = self._unchanged(start, end)
        return initializer is not None and self.is_collection(
            *initializer.value, depth + 1
        )

    def has_fixed_elements(self, start: int, end: int) -> bool:
        """Whether looking something up can only return a fixed value."""
        start, end = self.unwrap(start, end)
        return self._is_map(start, end, 1, 0) or (
            self.is_collection(start, end) and not self._is_map(start, end, 0, 0)
        )

    def is_fixed(self, start: int, end: int) -> bool:
        """Whether a value, and everything inside it, is fixed."""
        if self._is_map(start, end, 0, 0):
            return self._is_map(start, end, 1, 0)
        return self.is_scalar(start, end) or self.is_collection(start, end)

    def initializer_span(self, start: int, end: int) -> Span | None:
        initializer = self._initializer(*self.unwrap(start, end))
        return trim(self.lexed.code, *initializer.value) if initializer else None

    def _is_map(self, start: int, end: int, side: int, depth: int) -> bool:
        """Whether a map has fixed keys (``side`` 0) or fixed values (1)."""
        known = self._known.get((start, end, side))
        if known is None:
            known = self._reads_as_map(start, end, side, depth)
            self._known[start, end, side] = known
        return known

    def _reads_as_map(self, start: int, end: int, side: int, depth: int) -> bool:
        start, end = self.unwrap(start, end)
        if start >= end or depth > _MAX_DEPTH:
            return False
        pairs = self._arguments(start, end, _READ_ONLY_MAPS | _MUTABLE_MAPS)
        if pairs is not None:
            return all(self._is_pair(*span, side, depth + 1) for span in pairs)
        initializer = self._unchanged(start, end)
        return initializer is not None and self._is_map(
            *initializer.value, side, depth + 1
        )

    def _is_pair(self, start: int, end: int, side: int, depth: int) -> bool:
        parts = split_operator(self.lexed, start, end, "to")
        return (
            len(parts) == 2
            and self.origins.is_library_member("to")
            and self.is_scalar(*parts[side], depth)
        )

    def _arguments(
        self, start: int, end: int, factories: frozenset[str]
    ) -> list[Span] | None:
        code = self.lexed.code
        match = _FACTORY_RE.match(code, start, end)
        if (
            not match
            or match.group("name") not in factories
            or self.lexed.close_of(match.end() - 1) != end - 1
            or not self.origins.is_library_function(match.group("name"), start)
        ):
            return None
        return split_spans(code, match.end(), end - 1)

    def _initializer(self, start: int, end: int) -> Initializer | None:
        binding = self._binding(start, end)
        return self.bindings.initializer(binding) if binding else None

    def _binding(self, start: int, end: int) -> Binding | None:
        match = _REFERENCE_RE.fullmatch(self.lexed.code, start, end)
        if match is None:
            return None
        name = match.group("name").strip("`")
        owner = (match.group("owner") or "").strip("`")
        if not owner:
            return self.bindings.visible(name, start)
        if owner == "this":
            return self.bindings.visible(name, start, members_only=True)
        spans = self.class_spans.get(owner, [])
        if len(spans) != 1 or self.bindings.visible(owner, start) is not None:
            return None
        return self.bindings.member(spans[0], name)

    def _unchanged(self, start: int, end: int) -> Initializer | None:
        """The initializer of a collection that still holds what it started with."""
        initializer = self._initializer(start, end)
        if initializer is None:
            return None
        code = self.lexed.code
        name = code[start:end].rpartition(".")[2].strip(" \t`")
        factory = _FACTORY_RE.match(code, *self.unwrap(*initializer.value))
        if factory and factory.group("name") in _MUTABLE | _MUTABLE_MAPS:
            readable = initializer.private and self._is_only_read(name)
            return initializer if readable else None
        if any(_CAST_RE.match(code, at) for at in self._mentions(name)):
            return None
        return initializer

    def _mentions(self, name: str) -> list[int]:
        if name not in self._mentioned:
            pattern = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)")
            self._mentioned[name] = [
                match.end() for match in pattern.finditer(self.lexed.code)
            ]
        return self._mentioned[name]

    def _is_only_read(self, name: str) -> bool:
        code = self.lexed.code
        for end in self._mentions(name):
            before = code[max(0, end - len(name) - 40) : end - len(name)]
            if re.search(r"\b(?:val|var)\s+$", before) or _READ_RE.match(code, end):
                continue
            if not _MEMBERSHIP_RE.search(before) or _ACCESS_RE.match(code, end):
                return False
        return True

    def unwrap(self, start: int, end: int) -> Span:
        start, end = trim(self.lexed.code, start, end)
        while (
            self.lexed.code.startswith("(", start)
            and self.lexed.close_of(start) == end - 1
        ):
            start, end = trim(self.lexed.code, start + 1, end - 1)
        return start, end
